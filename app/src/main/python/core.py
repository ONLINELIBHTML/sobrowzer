"""Ядро SoBrowser для Android (Chaquopy). Без tkinter, UI делает Kotlin."""
import io, os, re, html, traceback, contextlib, importlib.util
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
import capstone as cs

ARCH = {"EM_X86_64": (cs.CS_ARCH_X86, cs.CS_MODE_64), "EM_386": (cs.CS_ARCH_X86, cs.CS_MODE_32),
        "EM_AARCH64": (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM), "EM_ARM": (cs.CS_ARCH_ARM, cs.CS_MODE_ARM)}
B = None
PLUG = {}


class Binary:
    def __init__(s, path):
        s.path = path
        s.data = bytearray(open(path, "rb").read())
        s.parse()

    def parse(s):
        s.elf = ELFFile(io.BytesIO(bytes(s.data)))
        arch, mode = ARCH[s.elf["e_machine"]]
        s.md = cs.Cs(arch, mode)
        s.md.detail = True
        funcs = set()
        for sec in s.elf.iter_sections():
            if isinstance(sec, SymbolTableSection):
                for sym in sec.iter_symbols():
                    if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] and sym["st_value"]:
                        funcs.add((sym.name, sym["st_value"], sym["st_size"]))
        s.funcs = sorted(funcs, key=lambda f: f[1])

    def read_va(s, addr, size):
        off = next(s.elf.address_offsets(addr), None)
        return bytes(s.data[off:off + size]) if off is not None else b""

    def disasm(s, addr, size):
        return list(s.md.disasm(s.read_va(addr, size), addr))

    def cfg(s, addr, size):
        ins = s.disasm(addr, size)
        if not ins:
            return {}
        end, lead, info = addr + size, {addr}, {}
        for i in ins:
            kind = t = None
            if cs.CS_GRP_RET in i.groups:
                kind = "ret"
            elif cs.CS_GRP_JUMP in i.groups:
                imm = [o.imm for o in i.operands if o.type == cs.CS_OP_IMM]
                t = imm[-1] if imm else None
                kind = "jmp" if i.mnemonic in ("jmp", "b") else "cond"
            if kind:
                info[i.address] = (kind, t)
                if t is not None and addr <= t < end:
                    lead.add(t)
                lead.add(i.address + i.size)
        blocks, cur = {}, None
        for i in ins:
            if i.address in lead:
                cur = i.address
                blocks[cur] = {"ins": [], "succ": []}
            blocks[cur]["ins"].append(i)
        for b in blocks.values():
            last = b["ins"][-1]
            k, t = info.get(last.address, (None, None))
            nxt = last.address + last.size
            if k in ("jmp", "cond") and t in blocks:
                b["succ"].append((t, "jmp" if k == "jmp" else "true"))
            if k in (None, "cond") and nxt in blocks:
                b["succ"].append((nxt, "false" if k == "cond" else "next"))
        return blocks


class API:
    """Доступен плагинам и python-скриптам как `api`."""
    path = property(lambda s: B.path)
    def log(s, *a): print(*a)
    def functions(s): return list(B.funcs)
    def disasm(s, addr, size): return [(i.address, i.mnemonic, i.op_str) for i in B.disasm(addr, size)]
    def read(s, addr, size): return B.read_va(addr, size)
    def data(s): return B.data
    def patch(s, off, bs): B.data[off:off + len(bs)] = bs
    def add_menu(s, label, fn): PLUG[label] = fn


def _capture(fn):
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            fn()
    except Exception:
        buf.write(traceback.format_exc())
    return buf.getvalue()


# ---- вызывается из Kotlin
def open_file(path):
    global B
    B = Binary(path)
    return [f"{a:08x} {z:5d} {n}" for n, a, z in B.funcs]


def disasm_text(i):
    n, a, z = B.funcs[i]
    return "\n".join(f"{x.address:08x}  {x.bytes.hex():<16} {x.mnemonic:<7} {x.op_str}" for x in B.disasm(a, z))


def cfg_svg(i):
    n, a, z = B.funcs[i]
    blocks = B.cfg(a, z)
    if not blocks:
        return "<p>нет данных</p>"
    start = min(blocks)
    level, q = {start: 0}, [start]
    while q:
        x = q.pop(0)
        for t, _ in blocks[x]["succ"]:
            if t not in level:
                level[t] = level[x] + 1
                q.append(t)
    for x in blocks:
        level.setdefault(x, max(level.values()) + 1)
    rows = {}
    for x in sorted(blocks, key=lambda v: (level[v], v)):
        rows.setdefault(level[x], []).append(x)
    W, y, pos = 280, 20, {}
    h = lambda x: 14 * min(len(blocks[x]["ins"]), 12) + 10
    for l in sorted(rows):
        for j, x in enumerate(rows[l]):
            pos[x] = (20 + j * (W + 40), y)
        y += max(h(x) for x in rows[l]) + 50
    col = {"true": "green", "false": "red", "jmp": "blue", "next": "blue"}
    out = ['<defs><marker id="m" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">'
           '<path d="M0,0 L8,4 L0,8 z" fill="#555"/></marker></defs>']
    for x, b in blocks.items():
        for t, k in b["succ"]:
            out.append(f'<line x1="{pos[x][0] + W / 2}" y1="{pos[x][1] + h(x)}" x2="{pos[t][0] + W / 2}" '
                       f'y2="{pos[t][1]}" stroke="{col[k]}" marker-end="url(#m)"/>')
    for x, b in blocks.items():
        px, py = pos[x]
        out.append(f'<rect x="{px}" y="{py}" width="{W}" height="{h(x)}" fill="#f6f6f6" stroke="#333"/>')
        lines = [f"{i.address:x}: {i.mnemonic} {i.op_str}" for i in b["ins"][:12]]
        if len(b["ins"]) > 12:
            lines[-1] = "…"
        ts = "".join(f'<tspan x="{px + 5}" dy="14">{html.escape(l)}</tspan>' for l in lines)
        out.append(f'<text x="{px + 5}" y="{py}" font-family="monospace" font-size="11">{ts}</text>')
    width = max(p[0] for p in pos.values()) + W + 40
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{y + 20}">{"".join(out)}</svg>'


def hex_page(p):
    base, d, out = p * 0x1000, B.data, []
    for o in range(base, min(base + 0x1000, len(d)), 16):
        c = d[o:o + 16]
        out.append(f"{o:08x} {' '.join(f'{b:02x}' for b in c):<47} "
                   f"{''.join(chr(b) if 32 <= b < 127 else '.' for b in c)}")
    return "\n".join(out)


def patch(off_hex, bytes_hex):
    try:
        off, bs = int(off_hex, 16), bytes.fromhex(bytes_hex)
    except ValueError:
        return "Неверный hex"
    if off + len(bs) > len(B.data):
        return "Выход за пределы файла"
    API().patch(off, bs)
    B.parse()
    return f"Патч {len(bs)} байт по 0x{off:x}"


def data():
    return bytes(B.data)


def _strings():
    for m in re.finditer(rb"[\x20-\x7e]{6,}", bytes(B.data)):
        print(f"{m.start():08x}: {m.group().decode()}")


def load_plugins(d):
    PLUG.clear()
    PLUG["Строки (ASCII)"] = _strings
    for f in sorted(os.listdir(d)):
        if f.endswith(".py"):
            try:
                spec = importlib.util.spec_from_file_location(f[:-3], os.path.join(d, f))
                m = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(m)
                m.register(API())
            except Exception:
                print("Ошибка плагина", f, traceback.format_exc())
    return list(PLUG)


def run_plugin(label):
    return _capture(PLUG[label])


def run_script(path):
    return _capture(lambda: exec(compile(open(path).read(), path, "exec"),
                                 {"api": API(), "__name__": "__script__"}))
