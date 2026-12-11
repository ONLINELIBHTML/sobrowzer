package dev.sobrowser

import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.webkit.WebView
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import com.chaquo.python.PyObject
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import java.io.File

class MainActivity : AppCompatActivity() {
    private lateinit var core: PyObject
    private lateinit var plugDir: File
    private val tabs = ArrayList<View>()
    private lateinit var fl: ListView
    private lateinit var dis: TextView
    private lateinit var web: WebView
    private lateinit var hex: TextView
    private lateinit var logTv: TextView
    private lateinit var hOff: EditText
    private lateinit var pOff: EditText
    private lateinit var pBytes: EditText
    private var page = 0
    private var loaded = false

    private val openLib = registerForActivityResult(ActivityResultContracts.OpenDocument()) { it?.let(::loadLib) }
    private val saveLib = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { it?.let(::saveTo) }
    private val openScript = registerForActivityResult(ActivityResultContracts.OpenDocument()) { it?.let(::runScript) }
    private val openPlugin = registerForActivityResult(ActivityResultContracts.OpenDocument()) { it?.let(::addPlugin) }

    private fun ui(f: () -> Unit) = runOnUiThread(f)
    private fun bg(w: () -> Unit) = Thread {
        try { w() } catch (e: Exception) { ui { say(e.toString()); show(4) } }
    }.start()
    private fun say(s: String) { logTv.append(s + "\n") }
    private fun show(i: Int) = tabs.forEachIndexed { k, v -> v.visibility = if (k == i) View.VISIBLE else View.GONE }
    private fun mono(t: TextView, size: Float) { t.typeface = Typeface.MONOSPACE; t.textSize = size; t.setTextIsSelectable(true) }
    private fun btn(t: String, f: () -> Unit) = Button(this).apply { text = t; isAllCaps = false; setOnClickListener { f() } }
    private fun scroll(v: View): View = ScrollView(this).apply { addView(HorizontalScrollView(context).apply { addView(v) }) }

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        if (!Python.isStarted()) Python.start(AndroidPlatform(this))
        core = Python.getInstance().getModule("core")
        plugDir = File(filesDir, "plugins").apply { mkdirs() }

        fl = ListView(this).apply { setOnItemClickListener { _, _, i, _ -> pick(i) } }
        dis = TextView(this).also { mono(it, 9f) }
        web = WebView(this).apply {
            settings.builtInZoomControls = true; settings.displayZoomControls = false
            settings.useWideViewPort = true; settings.loadWithOverviewMode = true
        }
        hex = TextView(this).also { mono(it, 8f) }
        logTv = TextView(this).also { mono(it, 9f) }
        hOff = EditText(this).apply { hint = "offset hex"; setSingleLine() }
        pOff = EditText(this).apply { hint = "патч: offset"; setSingleLine() }
        pBytes = EditText(this).apply { hint = "байты hex"; setSingleLine() }

        val hexPanel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(LinearLayout(context).apply {
                addView(hOff, LinearLayout.LayoutParams(0, -2, 1f))
                addView(btn("Go") { page = (hOff.text.toString().toLongOrNull(16) ?: 0L).toInt() / 0x1000; showHex() })
                addView(btn("◀") { page = maxOf(0, page - 1); showHex() })
                addView(btn("▶") { page++; showHex() })
            })
            addView(scroll(hex), LinearLayout.LayoutParams(-1, 0, 1f))
            addView(LinearLayout(context).apply {
                addView(pOff, LinearLayout.LayoutParams(0, -2, 1f))
                addView(pBytes, LinearLayout.LayoutParams(0, -2, 2f))
                addView(btn("OK") { applyPatch() })
            })
        }
        tabs += listOf(fl, scroll(dis), web, hexPanel, scroll(logTv))
        val names = listOf("Функции", "Дизасм", "CFG", "Hex", "Лог")

        val bar = LinearLayout(this).apply {
            addView(btn("Открыть") { openLib.launch(arrayOf("*/*")) })
            addView(btn("Сохранить") { if (loaded) saveLib.launch("patched.so") })
            addView(btn("Скрипт") { openScript.launch(arrayOf("*/*")) })
            addView(btn("Плагины") { plugins() })
        }
        val tabBar = LinearLayout(this).apply { names.forEachIndexed { i, n -> addView(btn(n) { show(i) }) } }
        val content = FrameLayout(this).apply { tabs.forEach { addView(it) } }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(HorizontalScrollView(context).apply { addView(bar) })
            addView(HorizontalScrollView(context).apply { addView(tabBar) })
            addView(content, LinearLayout.LayoutParams(-1, 0, 1f))
        })
        show(0)
        bg { core.callAttr("load_plugins", plugDir.absolutePath) }
    }

    private fun loadLib(u: Uri) = bg {
        val f = File(cacheDir, "lib.so")
        contentResolver.openInputStream(u)!!.use { i -> f.outputStream().use { i.copyTo(it) } }
        val items = core.callAttr("open_file", f.absolutePath).asList().map { it.toString() }
        ui {
            fl.adapter = ArrayAdapter(this, android.R.layout.simple_list_item_1, items)
            loaded = true; page = 0; showHex(); say("Функций: ${items.size}"); show(0)
        }
    }

    private fun pick(i: Int) = bg {
        val d = core.callAttr("disasm_text", i).toString()
        val svg = core.callAttr("cfg_svg", i).toString()
        ui {
            dis.text = d
            web.loadDataWithBaseURL(null, "<html><body style='margin:0'>$svg</body></html>", "text/html", "utf-8", null)
            show(1)
        }
    }

    private fun showHex() { if (loaded) bg { val t = core.callAttr("hex_page", page).toString(); ui { hex.text = t } } }

    private fun applyPatch() { if (loaded) bg {
        val r = core.callAttr("patch", pOff.text.toString(), pBytes.text.toString()).toString()
        ui { say(r); showHex() }
    } }

    private fun saveTo(u: Uri) = bg {
        val d = core.callAttr("data").toJava(ByteArray::class.java)
        contentResolver.openOutputStream(u)!!.use { it.write(d) }
        ui { say("Сохранено") }
    }

    private fun runScript(u: Uri) = bg {
        if (!loaded) { ui { say("Сначала откройте .so"); show(4) }; return@bg }
        val f = File(cacheDir, "script.py")
        contentResolver.openInputStream(u)!!.use { i -> f.outputStream().use { i.copyTo(it) } }
        val out = core.callAttr("run_script", f.absolutePath).toString()
        ui { say(out); show(4) }
    }

    private fun addPlugin(u: Uri) = bg {
        val f = File(plugDir, "plugin_${System.currentTimeMillis()}.py")
        contentResolver.openInputStream(u)!!.use { i -> f.outputStream().use { i.copyTo(it) } }
        core.callAttr("load_plugins", plugDir.absolutePath)
        ui { say("Плагин добавлен") }
    }

    private fun plugins() = bg {
        val labels = core.callAttr("load_plugins", plugDir.absolutePath).asList().map { it.toString() }
        ui {
            AlertDialog.Builder(this).setItems((labels + "+ Добавить плагин (.py)").toTypedArray()) { _, i ->
                if (i == labels.size) openPlugin.launch(arrayOf("*/*"))
                else if (loaded) bg { val r = core.callAttr("run_plugin", labels[i]).toString(); ui { say(r); show(4) } }
            }.show()
        }
    }
}