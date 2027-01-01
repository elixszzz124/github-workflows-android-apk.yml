package de.netscorex.app

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.text.InputFilter
import android.text.InputType
import android.view.Gravity
import android.view.inputmethod.EditorInfo
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.*
import org.json.JSONArray
import org.json.JSONObject
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.Executors
import javax.net.ssl.HttpsURLConnection

object Theme {
    val bg = Color.rgb(8, 13, 25)
    val panel = Color.rgb(18, 28, 46)
    val panel2 = Color.rgb(24, 38, 60)
    val accent = Color.rgb(68, 224, 185)
    val blue = Color.rgb(100, 170, 255)
    val white = Color.rgb(239, 245, 252)
    val muted = Color.rgb(153, 171, 194)
    val danger = Color.rgb(255, 145, 130)
}

object VinValidator {
    private val W = intArrayOf(8,7,6,5,4,3,2,10,0,9,8,7,6,5,4,3,2)
    private const val OK = "0123456789ABCDEFGHJKLMNPRSTUVWXYZ"
    private fun t(c: Char) = when (c) {
        in '0'..'9' -> c - '0'
        'A','J' -> 1; 'B','K','S' -> 2; 'C','L','T' -> 3; 'D','M','U' -> 4
        'E','N','V' -> 5; 'F','W' -> 6; 'G','P','X' -> 7; 'H','Y' -> 8; 'R','Z' -> 9
        else -> -1
    }
    fun isValid(vin: String): Boolean {
        val v = vin.trim().uppercase()
        if (v.length != 17 || v.any { it !in OK }) return false
        val sum = v.indices.sumOf { t(v[it]) * W[it] }
        val rem = sum % 11
        val exp = if (rem == 10) 'X' else ('0' + rem)
        return v[0] !in "12345" || v[8] == exp
    }
    fun normalize(raw: String): String? {
        val v = raw.trim().uppercase().filter { it.isLetterOrDigit() }
        return if (isValid(v)) v else null
    }
}

class Elm327Client(private val socket: BluetoothSocket) {
    private val input: InputStream = socket.inputStream
    private val output: OutputStream = socket.outputStream
    fun init(): List<String> = listOf("ATZ","ATE0","ATL0","ATS0","ATH1","ATSP0").map { "$it -> ${send(it)}" }
    fun send(cmd: String, timeout: Long = 3500): String {
        synchronized(socket) {
            output.write("$cmd\r".toByteArray(Charsets.US_ASCII)); output.flush()
            val sb = StringBuilder(); val end = System.currentTimeMillis() + timeout
            while (System.currentTimeMillis() < end) {
                val b = try { input.read() } catch (_: Exception) { break }
                if (b < 0) break
                val ch = b.toChar()
                if (ch == '>') break
                if (ch != '\r' && ch != '\n') sb.append(ch)
                if (sb.length > 8192) break
            }
            return sb.toString().trim()
        }
    }
    fun close() { try { socket.close() } catch (_: Exception) {} }
}

data class PidDef(val pid: String, val name: String, val unit: String, val bytes: Int, val decode: (IntArray) -> Double)

object ObdProtocol {
    val LIVE = listOf(
        PidDef("010C","Motordrehzahl","rpm",2){ (it[0]*256+it[1])/4.0 },
        PidDef("010D","Geschwindigkeit","km/h",1){ it[0].toDouble() },
        PidDef("0105","Kühlmitteltemperatur","°C",1){ it[0]-40.0 },
        PidDef("0104","Motorlast","%",1){ it[0]*100.0/255.0 },
        PidDef("010B","Ansaugkrümmerdruck","kPa",1){ it[0].toDouble() },
        PidDef("010F","Ansauglufttemperatur","°C",1){ it[0]-40.0 },
        PidDef("0111","Drosselklappe","%",1){ it[0]*100.0/255.0 }
    )
    fun decode(p: PidDef, resp: String): Double? {
        val hex = resp.replace(" ", "").uppercase()
        val marker = "41" + p.pid.drop(2)
        val idx = hex.indexOf(marker); if (idx < 0) return null
        val bytes = hex.substring(idx + marker.length).chunked(2).mapNotNull { it.toIntOrNull(16) }
        if (bytes.size < p.bytes) return null
        return p.decode(bytes.take(p.bytes).toIntArray())
    }
}

object IsoTpReassembler {
    data class Frame(val ecu: String, val data: ByteArray)
    fun parse(raw: String): Map<String, List<Frame>> {
        val res = mutableMapOf<String, MutableList<Frame>>()
        raw.lines().forEach { line ->
            val hex = line.replace(" ", "").uppercase()
            if (hex.length < 6 || !hex.all { it in "0123456789ABCDEF" }) return@forEach
            val ecu = hex.substring(0, 3)
            val bytes = hex.substring(3).chunked(2).mapNotNull { it.toIntOrNull(16)?.toByte() }.toByteArray()
            if (bytes.isNotEmpty()) res.getOrPut(ecu) { mutableListOf() }.add(Frame(ecu, bytes))
        }
        return res
    }
    fun reassemble(frames: List<Frame>): ByteArray {
        if (frames.isEmpty()) return ByteArray(0)
        val first = frames.first().data
        if (first.isEmpty()) return ByteArray(0)
        return when ((first[0].toInt() and 0xF0) shr 4) {
            0 -> first.copyOfRange(1, first.size)
            1 -> {
                val len = ((first[0].toInt() and 0x0F) shl 8) or (first[1].toInt() and 0xFF)
                val out = ArrayList<Byte>(len)
                for (i in 2 until first.size) out.add(first[i])
                frames.drop(1).forEach { f ->
                    if ((f.data[0].toInt() and 0xF0) shr 4 == 2)
                        for (i in 1 until f.data.size) if (out.size < len) out.add(f.data[i])
                }
                out.take(len).toByteArray()
            }
            else -> ByteArray(0)
        }
    }
}

class DiagnosticSession {
    private var client: Elm327Client? = null
    var connected = false; private set
    var deviceName = ""; private set
    var protocol = ""; private set
    var lastLive: Map<String, Double?> = emptyMap(); private set

    fun connect(device: BluetoothDevice): Result<List<String>> = runCatching {
        val socket = device.createRfcommSocketToServiceRecord(UUID.fromString("00001101-0000-1000-8000-00805F9B34FB"))
        socket.connect()
        val c = Elm327Client(socket)
        val log = c.init()
        client = c; connected = true; deviceName = device.name ?: "ELM327"
        protocol = c.send("ATDPN").let { if (it.startsWith("A")) "Auto(${it.drop(1)})" else it.ifBlank{"unbekannt"} }
        log
    }
    fun readLive(): Map<String, Double?> {
        val c = client ?: return emptyMap()
        val r = ObdProtocol.LIVE.associate { it.name to ObdProtocol.decode(it, c.send(it.pid)) }
        lastLive = r; return r
    }
    fun readDtcs(): List<String> {
        val c = client ?: return emptyList()
        val payload = IsoTpReassembler.reassemble(IsoTpReassembler.parse(c.send("03")).values.flatten())
        if (payload.isEmpty() || payload[0] != 0x43.toByte()) return emptyList()
        val codes = mutableListOf<String>(); val sys = listOf("P","C","B","U"); var i = 1
        while (i + 1 < payload.size) {
            val a = payload[i].toInt() and 0xFF; val b = payload[i+1].toInt() and 0xFF; i += 2
            if (a == 0 && b == 0) continue
            codes.add(sys[(a shr 6) and 3].toString() + ((a shr 4) and 3) + "%02X%02X".format(a and 0x0F, b))
        }
        return codes
    }
    fun clearDtcs() = client?.send("04") ?: "Nicht verbunden"
    fun readReadiness(): ByteArray? {
        val c = client ?: return null
        val p = IsoTpReassembler.reassemble(IsoTpReassembler.parse(c.send("0101")).values.flatten())
        return if (p.size >= 6 && p[0] == 0x41.toByte() && p[1] == 0x01.toByte()) p.copyOfRange(2, 6) else null
    }
    fun close() { client?.close(); client = null; connected = false }
}

data class ChatContext(
    val vin: String? = null,
    val make: String? = null,
    val model: String? = null,
    val year: String? = null,
    val live: Map<String, Double?> = emptyMap(),
    val connected: Boolean = false
)

object WmiDatabase {
    private val MAP = mapOf(
        "WVW" to "Volkswagen: LMM, Zündspulen, Kühlwasserflansch, Kettenspanner TFSI, DSG-Mechatronik",
        "WAU" to "Audi: Kettenspanner TFSI, VANOS V6, Luftfederung, MMI/MOST",
        "WBA" to "BMW: VANOS M52/M54, DISA, KGE, Ausgleichsbehälter, Rost Hinterachse E46",
        "WDB" to "Mercedes: Bio-Kabelbaum W124, Leerlaufregler, Kraftstoffpumpenrelais, SBC W211",
        "W0L" to "Opel: Zündspule Z18XER, Steuerkette Z22SE, AGR CDTI",
        "VF1" to "Renault: Zündspulen 1.2 TCe, Steuerkette, DPF/AGR dCi",
        "JT2" to "Toyota: Ölverbrauch 1ZZ/2AZ, Wasserpumpe, Hybrid-Inverter",
        "5YJ" to "Tesla: HV-Batterie-Degradation, Drive-Unit, 12V-Batterie",
        "ZFA" to "Fiat: MultiAir, DPF Multijet, Bodycomputer"
    )
    fun lookup(vin: String): String? = if (vin.length >= 3) MAP[vin.take(3).uppercase()] else null
}

interface LlmProvider {
    val id: String
    val displayName: String
    val isAvailable: Boolean
    fun generate(prompt: String, maxTokens: Int = 256, temperature: Float = 0.7f): String
}

object NullLlmProvider : LlmProvider {
    override val id = "null"
    override val displayName = "Kein LLM (regelbasiert)"
    override val isAvailable = false
    override fun generate(prompt: String, maxTokens: Int, temperature: Float): String =
        throw UnsupportedOperationException("LLM nicht konfiguriert")
}

object LlmRegistry {
    private val providers = mutableListOf<LlmProvider>(NullLlmProvider)
    @Volatile var activeProvider: LlmProvider = NullLlmProvider; private set
    fun register(p: LlmProvider) { providers.removeAll { it.id == p.id }; providers.add(p) }
    fun activate(id: String): Boolean {
        val p = providers.firstOrNull { it.id == id && it.isAvailable } ?: return false
        activeProvider = p; return true
    }
    fun isEnabled() = activeProvider.isAvailable
}

object ChatRouter {
    fun answer(q: String, ctx: ChatContext): String {
        val rule = RuleEngine.answer(q, ctx)
        if (!LlmRegistry.isEnabled() || !rule.startsWith("Das habe ich nicht")) return rule
        return try {
            LlmRegistry.activeProvider.generate("Kfz-Assistent, kurz auf Deutsch: $q", 256, 0.7f).trim().ifEmpty { rule }
        } catch (e: Exception) { "$rule\n[LLM-Fehler: ${e.message}]" }
    }
}

object RuleEngine {
    fun describeDtc(code: String): String? = DTC[code.uppercase()]
    fun isActionCommand(q: String) = q.contains("lies fehler") || q.contains("fehler auslesen") ||
            q.contains("lies live") || q.contains("live-daten") || q.contains("adapter-status")

    fun answer(question: String, ctx: ChatContext): String {
        val q = question.lowercase().trim()
        if (q.isEmpty()) return "Wie kann ich helfen?"
        if (isActionCommand(q)) return "Diese Aktion führe ich im Chat aus, wenn der Adapter verbunden ist."
        if (q.matches(Regex("^(hi|hallo|hey|moin|servus).*"))) {
            return "Hallo! " + (ctx.vin?.let { "VIN $it. " } ?: "") +
                    (if (ctx.connected) "Adapter verbunden." else "Adapter nicht verbunden.") +
                    " Frag zu OBD, DTC, Wartung, Tuning – oder „Was kannst du?“"
        }
        if (q.contains("was kannst du") || q == "hilfe") return HELP
        val dtcs = Regex("\\b[PCBU][0-3][0-9A-F]{3}\\b").findAll(question.uppercase()).map { it.value }.toList()
        if (dtcs.isNotEmpty()) return dtcs.joinToString("\n") { "• $it — ${DTC[it] ?: "unbekannter Code"}" }
        if (q.contains("drehzahl") || q.contains("geschwindigkeit") || q.contains("kühl") || q.contains("temperatur") || q.contains("last") || q.contains("drossel") || q.contains("live")) {
            if (ctx.live.isEmpty()) return "Keine Live-Daten. Im Diagnose-Screen „Live-Daten lesen“."
            return ctx.live.entries.joinToString("\n") { (k,v) -> "• $k: ${v?.let { "%.1f".format(it) } ?: "n/a"}" }
        }
        if (q.contains("tuning") || q.contains("umbau") || q.contains("leistung"))
            return "Tuning: Motor/Ansaugung/Abgas, Getriebe/Kupplung, Bremsen/Räder, Fahrwerk, Kühlung. Teile immer nach OEM-Nummer prüfen. DE: ABE / §19(2) StVZO beachten."
        if (q.contains("wartung") || q.contains("service") || q.contains("öl"))
            return "Richtwerte: Öl+Filter 10–15.000 km / 1 Jahr; Bremsflüssigkeit alle 2 Jahre; Zündkerzen 30–60.000 km; Reifenalter ab 6–8 Jahren prüfen."
        if (q.contains("teil") || q.contains("oem"))
            return "Teile im Tuning-Screen verwalten: OEM-Nummer, Fahrzeugbezug, Quelle, Rechte. Keine automatische Kompatibilitätsbestätigung."
        if (q.contains("fehler") || q.contains("dtc"))
            return "Fehler im Diagnose-Screen unter „Fehlercodes auslesen“. Mode 04 löscht DTC + Readiness – nur nach Ursachenbehebung."
        if (q.contains("vin") || q.contains("fahrzeug") || q.contains("profil"))
            return "VIN: 17 Zeichen ohne I/O/Q. Im Diagnose-Screen eingeben – Syntax + Prüfziffer werden geprüft. " +
                    (ctx.vin?.let { "Aktuell: $it" } ?: "Noch kein Profil.")
        val wmi = ctx.vin?.let { WmiDatabase.lookup(it) }
        if (wmi != null && (q.contains("problem") || q.contains("bekannt") || q.contains("vw") || q.contains("bmw") ||
                    q.contains("audi") || q.contains("mercedes") || q.contains("opel") || q.contains("ford") || q.contains("golf")))
            return "Bekannte Themen (${ctx.vin!!.take(3)}):\n• $wmi\n\nErfahrungswerte, keine Diagnose-Garantie."
        return "Nicht erkannt. Versuch: „Lies Fehler“, „Lies Live-Daten“, „Was bedeutet P0301?“, „Tuning-Tipps“, „Wartung“, „Was kannst du?“"
    }

    private const val HELP = "Regelbasierter Assistent (offline, kein LLM).\n\nBefehle:\n• Lies Fehler\n• Lies Live-Daten\n• Adapter-Status\n\nFragen:\n• Was bedeutet P0301?\n• Welche Drehzahl liegt an?\n• Wartung\n• Tuning-Tipps\n• Was kannst du?"

    private val DTC = mapOf(
        "P0101" to "Luftmassenmesser – Bereich", "P0102" to "Luftmassenmesser – Signal niedrig",
        "P0113" to "Ansauglufttemperatur – Signal hoch", "P0117" to "Kühlmitteltemp. – Signal niedrig",
        "P0118" to "Kühlmitteltemp. – Signal hoch", "P0128" to "Thermostat – Regeltemperatur nicht erreicht",
        "P0171" to "Gemisch zu mager Bank 1", "P0172" to "Gemisch zu fett Bank 1",
        "P0174" to "Gemisch zu mager Bank 2", "P0175" to "Gemisch zu fett Bank 2",
        "P0300" to "Zufällige Zündaussetzer", "P0301" to "Zündaussetzer Zylinder 1",
        "P0302" to "Zündaussetzer Zylinder 2", "P0303" to "Zündaussetzer Zylinder 3",
        "P0304" to "Zündaussetzer Zylinder 4", "P0305" to "Zündaussetzer Zylinder 5",
        "P0306" to "Zündaussetzer Zylinder 6", "P0325" to "Klopfsensor 1",
        "P0335" to "Kurbelwellensensor A", "P0340" to "Nockenwellensensor A",
        "P0351" to "Zündspule A", "P0352" to "Zündspule B",
        "P0401" to "EGR – Durchfluss zu gering", "P0403" to "EGR-Ventil Stromkreis",
        "P0420" to "Katalysator Bank 1 – Wirkungsgrad", "P0430" to "Katalysator Bank 2 – Wirkungsgrad",
        "P0440" to "EVAP-System", "P0442" to "EVAP – kleines Leck",
        "P0455" to "EVAP – großes Leck", "P0500" to "Geschwindigkeitssensor A",
        "P0505" to "Leerlaufregelung", "P0524" to "Öldruck zu niedrig",
        "P0700" to "Getriebe-Steuersystem", "P0715" to "Getriebe-Eingangsdrehzahlsensor",
        "P0740" to "Wandlerüberbrückungskupplung", "P2002" to "Partikelfilter Wirkungsgrad Bank 1",
        "P2463" to "DPF Rußbeladung – Regeneration nötig", "U0100" to "Komm. Motorsteuergerät verloren",
        "U0121" to "Komm. ABS-Steuergerät verloren", "U0155" to "Komm. Kombiinstrument verloren"
    )
}

class MainActivity : Activity() {
    private lateinit var content: LinearLayout
    private val session = DiagnosticSession()
    private var diag: ScreenDiagnose? = null
    private var tuning: ScreenTuning? = null
    private var chat: ScreenChat? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Theme.bg
        window.navigationBarColor = Theme.bg

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Theme.bg)
        }
        content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(content, LinearLayout.LayoutParams(-1, 0, 1f))

        val nav = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setBackgroundColor(Theme.panel2)
        }
        listOf("🔧\nDiagnose" to 0, "🏁\nTuning" to 1, "💬\nKI-Chat" to 2).forEach { (label, idx) ->
            nav.addView(TextView(this).apply {
                text = label; textSize = 12f; gravity = Gravity.CENTER
                setTextColor(Theme.muted); setOnClickListener { switchTo(idx) }
            }, LinearLayout.LayoutParams(0, dp(62), 1f))
        }
        root.addView(nav, LinearLayout.LayoutParams(-1, -2))
        setContentView(root)
        switchTo(0)
    }

    private fun switchTo(idx: Int) {
        diag = null; tuning = null; chat = null
        content.removeAllViews()
        when (idx) {
            0 -> {
                val scroll = ScrollView(this).apply { isFillViewport = true }
                val inner = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
                scroll.addView(inner, ScrollView.LayoutParams(-1, -2))
                content.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
                val s = ScreenDiagnose(this, inner, session)
                s.onRequestFilePick = { req, mime -> startActivityForResult(openDoc(mime), req) }
                diag = s; s.render()
            }
            1 -> {
                val scroll = ScrollView(this).apply { isFillViewport = true }
                val inner = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
                scroll.addView(inner, ScrollView.LayoutParams(-1, -2))
                content.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
                val s = ScreenTuning(this, inner)
                s.onRequestFilePick = { req, mime -> startActivityForResult(openDoc(mime), req) }
                tuning = s; s.render()
            }
            2 -> {
                val s = ScreenChat(this, content, session)
                chat = s; s.render()
            }
        }
    }

    private fun openDoc(mime: String) = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
        addCategory(Intent.CATEGORY_OPENABLE)
        type = mime
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK) return
        diag?.handleFileResult(requestCode, data?.data)
        tuning?.handleFileResult(requestCode, data?.data)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (grantResults.isNotEmpty())
            diag?.handlePermissionResult(requestCode, grantResults[0] == PackageManager.PERMISSION_GRANTED)
    }

    override fun onDestroy() { session.close(); super.onDestroy() }
    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
}

// ============================================================================
//  GEMEINSAME UI-HELFER
// ============================================================================
private fun ctxOf(activity: Activity) = activity.applicationContext

class Ui(private val a: Activity, private val c: LinearLayout) {
    fun dp(v: Int) = (v * a.resources.displayMetrics.density).toInt()
    fun lp(w: Int, h: Int, bottom: Int = 0) = LinearLayout.LayoutParams(w, h).apply { bottomMargin = dp(bottom) }
    fun rounded(color: Int, radius: Int) = GradientDrawable().apply {
        setColor(color); cornerRadius = dp(radius).toFloat()
    }
    fun title(s: String) = c.addView(TextView(a).apply {
        text = s; textSize = 23f; setTextColor(Theme.white); typeface = Typeface.DEFAULT_BOLD
        setPadding(0, dp(8), 0, dp(6))
    })
    fun subtitle(s: String) = c.addView(TextView(a).apply {
        text = s; textSize = 13f; setTextColor(Theme.muted); setPadding(0, 0, 0, dp(14))
    })
    fun section(s: String) = c.addView(TextView(a).apply {
        text = s; textSize = 10f; letterSpacing = .12f; setTextColor(Theme.accent)
        typeface = Typeface.DEFAULT_BOLD; setPadding(dp(2), dp(20), dp(2), dp(8))
    })
    fun mono(s: String) = TextView(a).apply {
        text = s; textSize = 12f; setTextColor(Theme.white); typeface = Typeface.MONOSPACE
        setPadding(dp(12), dp(12), dp(12), dp(12)); background = rounded(Theme.panel, 12)
    }
    fun btn(label: String, primary: Boolean, action: () -> Unit) = Button(a).apply {
        text = label; isAllCaps = false; textSize = 14f
        setTextColor(if (primary) Theme.bg else Theme.white)
        background = rounded(if (primary) Theme.accent else Theme.panel2, 12)
        setOnClickListener { action() }
    }
    fun card(name: String, detail: String, action: (() -> Unit)? = null) = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL; setPadding(dp(15), dp(13), dp(15), dp(13))
        background = rounded(Theme.panel, 14)
        addView(TextView(a).apply { text = name; textSize = 14f; setTextColor(Theme.white); typeface = Typeface.DEFAULT_BOLD })
        addView(TextView(a).apply { text = detail; textSize = 12f; setTextColor(Theme.muted); setPadding(0, dp(5), 0, 0) })
        if (action != null) { isClickable = true; setOnClickListener { action() } }
    }.also { it.layoutParams = lp(-1, -2, 8) }
    fun prefs() = a.getSharedPreferences("netscorex", Context.MODE_PRIVATE)
    fun enc(s: String) = URLEncoder.encode(s, "UTF-8")
}

// ============================================================================
//  SCREEN 1: OBD DIAGNOSE
// ============================================================================
class ScreenDiagnose(private val a: Activity, private val c: LinearLayout, private val session: DiagnosticSession) {
    private val ui = Ui(a, c)
    private val exec = Executors.newSingleThreadExecutor()
    private var status: TextView? = null
    private var vinField: EditText? = null
    private var liveOut: TextView? = null
    private var dtcOut: TextView? = null
    private var readyOut: TextView? = null
    private var devOut: TextView? = null
    private var lastReport = ""
    var onRequestFilePick: ((Int, String) -> Unit)? = null

    fun render() {
        c.removeAllViews(); c.setPadding(ui.dp(18), ui.dp(8), ui.dp(18), ui.dp(24))
        ui.title("OBD Diagnose & Programmierer")
        ui.subtitle("ELM327 · OBD-II · Fahrzeugprofil · Entwicklung · Renn-Analyse")

        status = TextView(a).apply {
            text = if (session.connected) "● Verbunden · ${session.deviceName}" else "● Nicht verbunden"
            textSize = 12f; setTextColor(if (session.connected) Theme.accent else Theme.muted)
            background = ui.rounded(Theme.panel, 10); setPadding(ui.dp(12), ui.dp(10), ui.dp(12), ui.dp(10))
        }
        c.addView(status, ui.lp(-1, -2, 10))

        ui.section("FAHRZEUGPROFIL")
        vinField = EditText(a).apply {
            hint = "17-stellige VIN"; setHintTextColor(Theme.muted); setTextColor(Theme.white)
            textSize = 16f; singleLine = true
            filters = arrayOf(InputFilter.AllCaps(), InputFilter.LengthFilter(17))
            background = ui.rounded(Theme.panel2, 12); setPadding(ui.dp(13), ui.dp(14), ui.dp(13), ui.dp(14))
        }
        c.addView(vinField, ui.lp(-1, ui.dp(50), 8))
        val vinInfo = TextView(a).apply { text = "Noch kein Fahrzeug geprüft."; textSize = 12f; setTextColor(Theme.muted) }
        c.addView(vinInfo, ui.lp(-1, -2, 8))
        c.addView(ui.btn("VIN prüfen & Profil anlegen", true) {
            val norm = VinValidator.normalize(vinField?.text?.toString().orEmpty())
            if (norm == null) { vinInfo.text = "VIN ungültig."; vinInfo.setTextColor(Theme.danger) }
            else {
                ui.prefs().edit().putString("auto_vin", norm).apply()
                vinInfo.text = "VIN gespeichert: $norm"; vinInfo.setTextColor(Theme.white)
            }
        }, ui.lp(-1, ui.dp(50), 14))

        ui.section("ADAPTERVERBINDUNG")
        c.addView(ui.btn("Gekoppelten OBD-Adapter anzeigen", true) { pickDevice() }, ui.lp(-1, ui.dp(50), 8))
        c.addView(ui.btn("Verbindung trennen", false) {
            session.close(); updateStatus("● Verbindung getrennt", Theme.muted)
        }, ui.lp(-1, ui.dp(44), 14))

        ui.section("LIVE-MESSWERTE")
        liveOut = ui.mono("Noch keine Live-Daten.")
        c.addView(liveOut, ui.lp(-1, -2, 8))
        c.addView(ui.btn("Live-Daten lesen", true) { readLive() }, ui.lp(-1, ui.dp(50), 8))

        ui.section("FEHLERSPEICHER")
        dtcOut = ui.mono("Noch keine Fehlercodes gelesen.")
        c.addView(dtcOut, ui.lp(-1, -2, 8))
        c.addView(ui.btn("Fehlercodes auslesen (Mode 03)", true) { readDtcs() }, ui.lp(-1, ui.dp(50), 6))
        c.addView(ui.btn("Fehlercodes löschen … (Mode 04)", false) {
            if (!session.connected) return@btn
            AlertDialog.Builder(a).setTitle("Fehlercodes löschen?")
                .setMessage("Mode 04 setzt DTCs und Readiness zurück. Fortfahren?")
                .setNegativeButton("Abbrechen", null)
                .setPositiveButton("Löschen") { _, _ -> exec.submit {
                    val r = try { session.clearDtcs() } catch (e: Exception) { e.message ?: "Fehler" }
                    a.runOnUiThread { dtcOut?.text = "Antwort Mode 04: $r" }
                } }.show()
        }, ui.lp(-1, ui.dp(48), 8))

        ui.section("ABGAS-BEREITSCHAFT")
        readyOut = ui.mono("Noch keine Readiness-Abfrage.")
        c.addView(readyOut, ui.lp(-1, -2, 8))
        c.addView(ui.btn("Readiness abfragen", true) { readReadiness() }, ui.lp(-1, ui.dp(50), 8))

        ui.section("BERICHT")
        c.addView(ui.btn("Diagnosebericht teilen", true) { shareReport() }, ui.lp(-1, ui.dp(50), 14))

        ui.section("ENTWICKLUNG & RENN-ANALYSE")
        devOut = ui.mono("Noch keine Datei geladen.")
        c.addView(devOut, ui.lp(-1, -2, 8))
        c.addView(ui.card("DBC-Datei öffnen", "CAN-Nachrichten und Signale lesend einlesen.") {
            onRequestFilePick?.invoke(7402, "*/*")
        }, ui.lp(-1, -2, 8))
        c.addView(ui.card("Telemetrie-CSV importieren", "Geschwindigkeit, Drehzahl, Runden auswerten.") {
            onRequestFilePick?.invoke(7401, "text/*")
        }, ui.lp(-1, -2, 8))
        c.addView(ui.card("Fahrzeugtechnik-Rechner", "Leistungsgewicht, Energie, Bremsweg.") { calculator() }, ui.lp(-1, -2, 8))

        ui.prefs().getString("auto_vin", null)?.takeIf { it.isNotBlank() }?.let { vinField?.setText(it) }
    }

    private fun pickDevice() {
        if (Build.VERSION.SDK_INT >= 31 && a.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
            a.requestPermissions(arrayOf(Manifest.permission.BLUETOOTH_CONNECT), 7301); return
        }
        val ad = BluetoothAdapter.getDefaultAdapter()
        if (ad == null || !ad.isEnabled) { updateStatus("Bluetooth nicht verfügbar/aktiv", Theme.danger); return }
        val devs = try { ad.bondedDevices?.toList().orEmpty() } catch (_: Exception) { emptyList() }
        if (devs.isEmpty()) { updateStatus("Keine gekoppelten Geräte", Theme.danger); return }
        val labels = devs.map { "${it.name ?: "Gerät"}\n${it.address}" }.toTypedArray()
        AlertDialog.Builder(a).setTitle("OBD-Adapter").setItems(labels) { _, i -> connect(devs[i]) }
            .setNegativeButton("Abbrechen", null).show()
    }

    private fun connect(device: BluetoothDevice) {
        updateStatus("● Verbinde …", Theme.muted)
        exec.submit {
            val r = session.connect(device)
            a.runOnUiThread {
                r.onSuccess { updateStatus("● Verbunden · ${device.name ?: "ELM327"} · ${session.protocol}", Theme.accent) }
                    .onFailure { updateStatus("Fehler: ${it.message}", Theme.danger) }
            }
        }
    }

    private fun readLive() {
        if (!session.connected) { updateStatus("Adapter verbinden", Theme.danger); return }
        updateStatus("● Lese Live-Daten …", Theme.muted)
        exec.submit {
            val v = try { session.readLive() } catch (_: Exception) { null }
            a.runOnUiThread {
                liveOut?.text = v?.entries?.joinToString("\n") { (k, x) -> "%-24s %s".format(k, x?.let { "%.1f".format(it) } ?: "n/a") } ?: "Fehler"
                lastReport = liveOut?.text?.toString().orEmpty()
                updateStatus("● Live-Daten gelesen", Theme.accent)
            }
        }
    }

    private fun readDtcs() {
        if (!session.connected) { updateStatus("Adapter verbinden", Theme.danger); return }
        updateStatus("● Lese DTCs …", Theme.muted)
        exec.submit {
            val codes = try { session.readDtcs() } catch (_: Exception) { null }
            a.runOnUiThread {
                dtcOut?.text = when {
                    codes == null -> "Fehler"
                    codes.isEmpty() -> "Keine Fehlercodes."
                    else -> codes.joinToString("\n") { "$it — ${RuleEngine.describeDtc(it) ?: "unbekannt"}" }
                }
                lastReport = dtcOut?.text?.toString().orEmpty()
                updateStatus("● DTC gelesen", Theme.accent)
            }
        }
    }

    private fun readReadiness() {
        if (!session.connected) { updateStatus("Adapter verbinden", Theme.danger); return }
        exec.submit {
            val b = try { session.readReadiness() } catch (_: Exception) { null }
            a.runOnUiThread {
                readyOut?.text = if (b == null) "Keine Antwort 0101" else
                    "MIL: ${if ((b[0].toInt() and 0x80) != 0) "JA" else "NEIN"}\nDTC-Anzahl: ${b[0].toInt() and 0x7F}\nRohbytes: ${b.joinToString(" ") { "%02X".format(it) }}"
                updateStatus("● Readiness gelesen", Theme.accent)
            }
        }
    }

    private fun shareReport() {
        val txt = "Sherry Copilot Diagnose\nVIN: ${ui.prefs().getString("auto_vin", "-")}\n\n${lastReport.ifBlank { "Keine Daten" }}"
        a.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"; putExtra(Intent.EXTRA_TEXT, txt)
        }, "Teilen"))
    }

    private fun calculator() {
        val lay = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL; setPadding(40, 40, 40, 40) }
        fun f(h: String) = EditText(a).apply { hint = h; inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_DECIMAL }
        val mass = f("Masse kg"); val power = f("Leistung kW"); val speed = f("km/h"); val mu = f("Reibwert μ")
        val res = TextView(a).apply { setTextColor(Theme.white) }
        listOf(mass, power, speed, mu, res).forEach { lay.addView(it) }
        AlertDialog.Builder(a).setTitle("Rechner").setView(lay)
            .setPositiveButton("Rechnen") { _, _ ->
                fun n(e: EditText) = e.text.toString().replace(',', '.').toDoubleOrNull()
                val m = n(mass); val p = n(power); val v = n(speed); val f = n(mu)
                res.text = if (m == null || p == null || v == null || f == null || m <= 0 || f <= 0) "Ungültig"
                else "kW/t: %.1f\nEnergie: %.1f kJ\nBremsweg: %.1f m".format(p / (m / 1000.0), 0.5 * m * (v / 3.6) * (v / 3.6) / 1000.0, (v / 3.6) * (v / 3.6) / (2 * f * 9.81))
            }.setNegativeButton("Zu", null).show()
    }

    fun handlePermissionResult(req: Int, granted: Boolean) { if (req == 7301 && granted) pickDevice() }
    fun handleFileResult(req: Int, uri: Uri?) {
        if (uri == null) return
        val content = try { a.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText().take(2_000_000) }.orEmpty() } catch (_: Exception) { "" }
        if (req == 7402) {
            val bo = Regex("(?m)^BO_ ").findAll(content).count(); val sg = Regex("(?m)^\\s*SG_ ").findAll(content).count()
            devOut?.text = "DBC geladen\nNachrichten: $bo\nSignale: $sg"
        } else if (req == 7401) {
            val lines = content.lines().filter { it.isNotBlank() }.take(100_001)
            val delim = listOf(',',';','\t').maxByOrNull { d -> lines.firstOrNull()?.count { it == d } ?: 0 } ?: ','
            val hdr = lines.firstOrNull()?.split(delim)?.map { it.trim().lowercase() }.orEmpty()
            fun col(vararg k: String) = hdr.indexOfFirst { h -> k.any { h.contains(it) } }
            fun stat(i: Int): String {
                if (i < 0) return "n/a"
                val vs = lines.drop(1).mapNotNull { it.split(delim).getOrNull(i)?.trim()?.replace(',', '.')?.toDoubleOrNull() }
                return if (vs.isEmpty()) "n/a" else "min %.1f · max %.1f · Ø %.1f".format(vs.minOrNull(), vs.maxOrNull(), vs.average())
            }
            devOut?.text = "CSV-Import: ${lines.size - 1} Zeilen\nSpeed: ${stat(col("speed","kmh"))}\nRPM: ${stat(col("rpm"))}"
        }
    }
    private fun updateStatus(t: String, col: Int) { a.runOnUiThread { status?.text = t; status?.setTextColor(col) } }
}

// ============================================================================
//  SCREEN 2: TUNING
// ============================================================================
class ScreenTuning(private val a: Activity, private val c: LinearLayout) {
    private val ui = Ui(a, c)
    private val exec = Executors.newSingleThreadExecutor()
    private var nhtsaOut: TextView? = null
    private var profOut: TextView? = null
    private var partOut: TextView? = null
    private var maintOut: TextView? = null
    private var sugOut: TextView? = null
    var onRequestFilePick: ((Int, String) -> Unit)? = null

    fun render() {
        c.removeAllViews(); c.setPadding(ui.dp(18), ui.dp(8), ui.dp(18), ui.dp(24))
        ui.title("Tuning & Entwicklung")
        ui.subtitle("Fahrzeugdatenbank · Teileliste · OSINT · Simulation · Wartung")

        ui.section("KI-AUTOMATIK · VORSCHLÄGE")
        sugOut = ui.mono(buildSuggestions())
        c.addView(sugOut, ui.lp(-1, -2, 12))

        ui.section("FAHRZEUGDATENBANK · NHTSA")
        c.addView(ui.btn("VIN online decodieren + Rückrufe suchen", true) { lookupNhtsa() }, ui.lp(-1, ui.dp(50), 8))
        nhtsaOut = ui.mono("Noch keine Online-Abfrage.")
        c.addView(nhtsaOut, ui.lp(-1, -2, 12))
        c.addView(ui.card("Fahrzeugprofil anlegen", "Marke, Modell, Baujahr, VIN lokal speichern.") { profileDialog() }, ui.lp(-1, -2, 8))
        profOut = ui.mono(profilesText())
        c.addView(profOut, ui.lp(-1, -2, 12))

        ui.section("TEILELISTE")
        c.addView(ui.card("Teileeintrag anlegen", "OEM-Nummer, Bauteil, Fahrzeug, Quelle, Rechte.") { partDialog() }, ui.lp(-1, -2, 8))
        partOut = ui.mono(partsText())
        c.addView(partOut, ui.lp(-1, -2, 12))

        ui.section("OSINT-RECHERCHE (BROWSER)")
        c.addView(ui.card("Suchbegriffe aus Fahrzeugprofil öffnen", "DuckDuckGo-Suche nach Zeichnungen, Handbüchern, Schaltplänen.") { openOsint() }, ui.lp(-1, -2, 12))

        ui.section("SIMULATION · 3D-KONZEPTMODELL")
        c.addView(ui.card("3D-Fahrzeugstudio öffnen", "Three.js-Konzeptmodell (benötigt Internet/WebGL).") { show3d() }, ui.lp(-1, -2, 8))
        c.addView(ui.card("Fahrzeugtechnik-Rechner", "Leistungsgewicht, Energie, Bremsweg.") { calculator() }, ui.lp(-1, -2, 8))

        ui.section("WARTUNGS- & SERVICEUCH")
        c.addView(ui.card("Wartungseintrag anlegen", "Datum, Kilometerstand, Tätigkeit.") { maintDialog() }, ui.lp(-1, -2, 8))
        maintOut = ui.mono(maintText())
        c.addView(maintOut, ui.lp(-1, -2, 12))

        ui.section("DOKUMENTE & EXPORT")
        c.addView(ui.card("Dokument verknüpfen", "PDF/Bild über Dateiauswahl registrieren.") {
            onRequestFilePick?.invoke(7501, "*/*")
        }, ui.lp(-1, -2, 8))
        c.addView(ui.card("Fahrzeugdaten als JSON exportieren", "Profile, Teile, Dokumente, Wartung exportieren.") { exportJson() }, ui.lp(-1, -2, 8))

        ui.section("LOKALES LLM (VORBEREITET)")
        c.addView(TextView(a).apply {
            text = if (LlmRegistry.isEnabled()) "Aktiv: ${LlmRegistry.activeProvider.displayName}"
            else "Deaktiviert – regelbasierter Assistent aktiv."
            textSize = 12f; setTextColor(Theme.white); setPadding(ui.dp(12), ui.dp(10), ui.dp(12), ui.dp(10))
            background = ui.rounded(Theme.panel, 10)
        }, ui.lp(-1, -2, 8))
        c.addView(ui.card("Lokales LLM aktivieren", "Ohne installierten llama.cpp-Provider bleibt Regelwerk aktiv.") {
            val ok = LlmRegistry.activate("llamacpp")
            Toast.makeText(a, if (ok) "LLM aktiv" else "Kein LLM installiert", Toast.LENGTH_LONG).show()
        }, ui.lp(-1, -2, 8))
    }

    private fun buildSuggestions(): String {
        val p = ui.prefs()
        val mk = p.getString("auto_make", "") ?: ""; val md = p.getString("auto_model", "") ?: ""
        val yr = p.getString("auto_year", "") ?: ""; val vin = p.getString("auto_vin", null)
        val sb = StringBuilder()
        sb.append("Fahrzeug: ${listOf(mk, md, yr).filter { it.isNotBlank() }.joinToString(" ").ifBlank { "nicht gesetzt" }}\n")
        if (!vin.isNullOrBlank()) sb.append("VIN: $vin\n")
        sb.append("\nTeilekategorien:\n• Motor / Ansaugung / Abgas\n• Getriebe / Kupplung / Antrieb\n• Bremsen / Räder / Reifen\n• Fahrwerk / Lager\n• Kühlung / Schmierung / Elektrik\n")
        if (mk.isNotBlank() || md.isNotBlank()) {
            sb.append("\nOSINT-Suchbegriffe:\n")
            listOf(
                "$mk $md $yr technical drawing exploded view",
                "$mk $md $yr workshop manual",
                "$mk $md $yr wiring diagram",
                "$mk $md $yr OEM parts catalogue"
            ).forEach { sb.append("• $it\n") }
        }
        sb.append("\nWartung (Richtwerte):\n• Öl+Filter 10–15.000 km / 1 Jahr\n• Bremsflüssigkeit 2 Jahre\n• Zündkerzen 30–60.000 km\n• Reifenalter 6–8 Jahre\n")
        return sb.toString().trim()
    }

    private fun profilesText(): String {
        val arr = JSONArray(ui.prefs().getString("vehicle_catalogue", "[]"))
        if (arr.length() == 0) return "Noch keine Fahrzeugprofile."
        return (arr.length() - 1 downTo 0).joinToString("\n") { i ->
            val o = arr.optJSONObject(i) ?: JSONObject()
            "• ${o.optString("make")} ${o.optString("model")} · ${o.optString("year")}  VIN: ${o.optString("vin").ifBlank { "-" }}"
        }
    }
    private fun partsText(): String {
        val arr = JSONArray(ui.prefs().getString("parts_catalogue", "[]"))
        if (arr.length() == 0) return "Noch keine Teile gespeichert."
        return (arr.length() - 1 downTo 0).joinToString("\n") { i ->
            val o = arr.optJSONObject(i) ?: JSONObject()
            "• ${o.optString("number")} · ${o.optString("name")}\n  ${o.optString("vehicle")} | Quelle: ${o.optString("source")}"
        }
    }
    private fun maintText(): String {
        val arr = JSONArray(ui.prefs().getString("maintenance", "[]"))
        if (arr.length() == 0) return "Noch keine Wartungseinträge."
        return (arr.length() - 1 downTo 0).joinToString("\n") { i ->
            val o = arr.optJSONObject(i) ?: JSONObject()
            "• ${o.optString("date")} · ${o.optLong("km")} km: ${o.optString("note")}"
        }
    }

    private fun profileDialog() {
        val lay = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL; setPadding(40, 40, 40, 40) }
        fun f(h: String) = EditText(a).apply { hint = h }
        val mk = f("Marke"); val md = f("Modell"); val yr = f("Baujahr"); val vin = f("VIN optional")
        listOf(mk, md, yr, vin).forEach { lay.addView(it) }
        AlertDialog.Builder(a).setTitle("Fahrzeugprofil").setView(lay)
            .setPositiveButton("Speichern") { _, _ ->
                val v = vin.text.toString().trim().uppercase()
                if (mk.text.isBlank() || md.text.isBlank() || yr.text.toString().toIntOrNull() == null) return@setPositiveButton
                if (v.isNotBlank() && !VinValidator.isValid(v)) return@setPositiveButton
                val arr = JSONArray(ui.prefs().getString("vehicle_catalogue", "[]"))
                arr.put(JSONObject().put("make", mk.text.toString()).put("model", md.text.toString())
                    .put("year", yr.text.toString()).put("vin", v))
                ui.prefs().edit().putString("vehicle_catalogue", arr.toString())
                    .putString("auto_make", mk.text.toString()).putString("auto_model", md.text.toString())
                    .putString("auto_year", yr.text.toString()).putString("auto_vin", if (v.isNotBlank()) v else ui.prefs().getString("auto_vin", ""))
                    .apply()
                profOut?.text = profilesText(); sugOut?.text = buildSuggestions()
            }.setNegativeButton("Abbrechen", null).show()
    }

    private fun partDialog() {
        val lay = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL; setPadding(40, 40, 40, 40) }
        fun f(h: String) = EditText(a).apply { hint = h }
        val num = f("OEM-/Teilenummer"); val name = f("Bauteil"); val veh = f("Fahrzeug")
        val src = f("Quelle"); val rights = f("Rechtestatus")
        listOf(num, name, veh, src, rights).forEach { lay.addView(it) }
        AlertDialog.Builder(a).setTitle("Teil anlegen").setView(lay)
            .setPositiveButton("Speichern") { _, _ ->
                if (num.text.isBlank() || name.text.isBlank()) return@setPositiveButton
                val arr = JSONArray(ui.prefs().getString("parts_catalogue", "[]"))
                arr.put(JSONObject().put("number", num.text.toString()).put("name", name.text.toString())
                    .put("vehicle", veh.text.toString()).put("source", src.text.toString()).put("rights", rights.text.toString()))
                ui.prefs().edit().putString("parts_catalogue", arr.toString()).apply()
                partOut?.text = partsText()
            }.setNegativeButton("Abbrechen", null).show()
    }

    private fun maintDialog() {
        val lay = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL; setPadding(40, 40, 40, 40) }
        val date = EditText(a).apply { setText(SimpleDateFormat("dd.MM.yyyy", Locale.GERMANY).format(Date())) }
        val km = EditText(a).apply { hint = "km"; inputType = InputType.TYPE_CLASS_NUMBER }
        val note = EditText(a).apply { hint = "Tätigkeit" }
        listOf(date, km, note).forEach { lay.addView(it) }
        AlertDialog.Builder(a).setTitle("Wartung").setView(lay)
            .setPositiveButton("Speichern") { _, _ ->
                val k = km.text.toString().toLongOrNull() ?: return@setPositiveButton
                if (note.text.isBlank()) return@setPositiveButton
                val arr = JSONArray(ui.prefs().getString("maintenance", "[]"))
                arr.put(JSONObject().put("date", date.text.toString()).put("km", k).put("note", note.text.toString()))
                ui.prefs().edit().putString("maintenance", arr.toString()).apply()
                maintOut?.text = maintText()
            }.setNegativeButton("Abbrechen", null).show()
    }

    private fun lookupNhtsa() {
        val vin = ui.prefs().getString("auto_vin", null)
        if (vin.isNullOrBlank() || !VinValidator.isValid(vin)) {
            Toast.makeText(a, "Erst gültige VIN im Diagnose-Screen anlegen", Toast.LENGTH_LONG).show(); return
        }
        nhtsaOut?.text = "Abfrage läuft …"
        exec.submit {
            val txt = try {
                val enc = ui.enc(vin)
                val j = JSONObject(getText("https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/$enc?format=json"))
                val o = j.optJSONArray("Results")?.optJSONObject(0) ?: JSONObject()
                fun f(k: String) = o.optString(k).ifBlank { "–" }
                "VIN-Decode:\nHersteller: ${f("Make")}\nModell: ${f("Model")}\nJahr: ${f("ModelYear")}\nMotor: ${f("EngineCylinders")} Zyl · ${f("DisplacementL")} L\nKraftstoff: ${f("FuelTypePrimary")}\nLand: ${f("PlantCountry")}"
            } catch (e: Exception) { "Abfrage fehlgeschlagen: ${e.message}" }
            a.runOnUiThread { nhtsaOut?.text = txt }
        }
    }

    private fun openOsint() {
        val p = ui.prefs()
        val q = listOf(p.getString("auto_make", ""), p.getString("auto_model", ""), p.getString("auto_year", ""))
            .orEmpty().filter { !it.isNullOrBlank() }.joinToString(" ")
        if (q.isBlank()) { Toast.makeText(a, "Erst Fahrzeugprofil anlegen", Toast.LENGTH_SHORT).show(); return }
        val url = "https://html.duckduckgo.com/html/?q=" + ui.enc("$q technical drawing workshop manual wiring diagram")
        try { a.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } catch (_: Exception) {}
    }

    private fun show3d() {
        val web = WebView(a).apply {
            settings.javaScriptEnabled = true; settings.allowFileAccess = false; settings.allowContentAccess = false
            webViewClient = WebViewClient()
        }
        val html = """
<!doctype html><html><body style="margin:0;background:#08101d">
<script type="importmap">{"imports":{"three":"https://unpkg.com/three@0.160.0/build/three.module.js","three/addons/":"https://unpkg.com/three@0.160.0/examples/jsm/"}}</script>
<script type="module">
import * as T from 'three'; import {OrbitControls} from 'three/addons/controls/OrbitControls.js';
const s=new T.Scene(); s.background=new T.Color(0x08101d);
const c=new T.PerspectiveCamera(45,innerWidth/innerHeight,.1,100); c.position.set(5,3,6);
const r=new T.WebGLRenderer({antialias:true}); r.setSize(innerWidth,innerHeight); document.body.appendChild(r.domElement);
s.add(new T.HemisphereLight(0xffffff,0x333344,2));
const m=x=>new T.MeshStandardMaterial({color:x,metalness:.4,roughness:.4});
const b=new T.Mesh(new T.BoxGeometry(3.6,.65,1.55),m(0x2d8dce)); b.position.y=1; s.add(b);
const cab=new T.Mesh(new T.BoxGeometry(1.9,.7,1.35),m(0x24465f)); cab.position.set(-.1,1.65,0); s.add(cab);
for(let x of [-1.15,1.15]) for(let z of [-.8,.8]) {
  const w=new T.Mesh(new T.CylinderGeometry(.48,.48,.25,24),m(0x10151d)); w.rotation.x=Math.PI/2; w.position.set(x,.55,z); s.add(w);
}
new OrbitControls(c,r.domElement);
(function a(){requestAnimationFrame(a);r.render(s,c)})();
</script></body></html>
        """.trimIndent()
        web.loadDataWithBaseURL("https://localhost/", html, "text/html", "UTF-8", null)
        AlertDialog.Builder(a).setTitle("3D-Konzept").setView(web)
            .setPositiveButton("Schließen", null).show()
    }

    private fun calculator() {
        val lay = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL; setPadding(40, 40, 40, 40) }
        fun f(h: String) = EditText(a).apply { hint = h; inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_DECIMAL }
        val mass = f("Masse kg"); val power = f("Leistung kW"); val speed = f("km/h"); val mu = f("μ")
        val res = TextView(a).apply { setTextColor(Theme.white) }
        listOf(mass, power, speed, mu, res).forEach { lay.addView(it) }
        AlertDialog.Builder(a).setTitle("Rechner").setView(lay)
            .setPositiveButton("Rechnen") { _, _ ->
                fun n(e: EditText) = e.text.toString().replace(',', '.').toDoubleOrNull()
                val m = n(mass); val p = n(power); val v = n(speed); val f = n(mu)
                res.text = if (m == null || p == null || v == null || f == null || m <= 0 || f <= 0) "Ungültig"
                else "kW/t: %.1f\nEnergie: %.1f kJ\nBremsweg: %.1f m".format(p / (m / 1000.0), 0.5 * m * (v / 3.6) * (v / 3.6) / 1000.0, (v / 3.6) * (v / 3.6) / (2 * f * 9.81))
            }.setNegativeButton("Zu", null).show()
    }

    private fun exportJson() {
        val p = ui.prefs()
        val exp = JSONObject()
            .put("vehicles", JSONArray(p.getString("vehicle_catalogue", "[]")))
            .put("parts", JSONArray(p.getString("parts_catalogue", "[]")))
            .put("documents", JSONArray(p.getString("vehicle_documents", "[]")))
            .put("maintenance", JSONArray(p.getString("maintenance", "[]")))
        a.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"; putExtra(Intent.EXTRA_TEXT, exp.toString(2))
        }, "JSON exportieren"))
    }

    fun handleFileResult(req: Int, uri: Uri?) {
        if (uri == null || req != 7501) return
        try { a.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION) } catch (_: Exception) {}
        val docs = JSONArray(ui.prefs().getString("vehicle_documents", "[]"))
        docs.put(JSONObject().put("name", uri.lastPathSegment ?: "Dokument").put("uri", uri.toString()))
        ui.prefs().edit().putString("vehicle_documents", docs.toString()).apply()
        Toast.makeText(a, "Dokument registriert", Toast.LENGTH_SHORT).show()
    }

    private fun getText(url: String): String {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 10000; readTimeout = 15000; setRequestProperty("User-Agent", "SherryCopilot/2.4")
        }
        try {
            if (conn.responseCode !in 200..299) throw IllegalStateException("HTTP ${conn.responseCode}")
            return conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText().take(1_500_000) }
        } finally { conn.disconnect() }
    }
}

// ============================================================================
//  SCREEN 3: KI-CHAT
// ============================================================================
class ScreenChat(private val a: Activity, private val c: LinearLayout, private val session: DiagnosticSession) {
    private val ui = Ui(a, c)
    private val io = Executors.newSingleThreadExecutor()
    private val msgs = mutableListOf<Pair<String,String>>()
    private var msgContainer: LinearLayout? = null
    private var scroll: ScrollView? = null
    private var input: EditText? = null

    fun render() {
        c.removeAllViews(); c.setPadding(0, 0, 0, 0)
        val header = LinearLayout(a).apply {
            orientation = LinearLayout.VERTICAL; setPadding(ui.dp(18), ui.dp(12), ui.dp(18), ui.dp(8))
        }
        header.addView(TextView(a).apply {
            text = "KI-Chat"; textSize = 22f; setTextColor(Theme.white); typeface = Typeface.DEFAULT_BOLD
        })
        header.addView(TextView(a).apply {
            text = "Regelbasiert · offline · Kontext aus Fahrzeugprofil & OBD"
            textSize = 11f; setTextColor(Theme.muted); setPadding(0, ui.dp(4), 0, 0)
        })
        c.addView(header, LinearLayout.LayoutParams(-1, -2))

        scroll = ScrollView(a).apply { isFillViewport = true; setPadding(ui.dp(10), 0, ui.dp(10), 0) }
        msgContainer = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL; setPadding(ui.dp(6), ui.dp(6), ui.dp(6), ui.dp(6)) }
        scroll!!.addView(msgContainer, ScrollView.LayoutParams(-1, -2))
        c.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))

        val quick = LinearLayout(a).apply { orientation = LinearLayout.HORIZONTAL; setPadding(ui.dp(8), ui.dp(4), ui.dp(8), ui.dp(4)) }
        listOf("Lies Fehler" to "Lies Fehler", "Live" to "Lies Live-Daten", "Wartung" to "Wartung", "Tuning" to "Tuning-Tipps", "Hilfe" to "Was kannst du?")
            .forEach { (label, prompt) ->
                quick.addView(Button(a).apply {
                    text = label; isAllCaps = false; textSize = 10f; setTextColor(Theme.accent)
                    background = ui.rounded(Theme.panel, 10); setPadding(2, 4, 2, 4)
                    setOnClickListener { send(prompt) }
                }, LinearLayout.LayoutParams(0, ui.dp(36), 1f).apply { leftMargin = 2; rightMargin = 2 })
            }
        c.addView(quick, LinearLayout.LayoutParams(-1, -2))

        val inputRow = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            setPadding(ui.dp(12), ui.dp(6), ui.dp(12), ui.dp(10))
        }
        input = EditText(a).apply {
            hint = "Frage eingeben …"; setHintTextColor(Theme.muted); setTextColor(Theme.white)
            textSize = 15f; background = ui.rounded(Theme.panel2, 14)
            setPadding(ui.dp(14), ui.dp(10), ui.dp(14), ui.dp(10))
            imeOptions = EditorInfo.IME_ACTION_SEND
            setOnEditorActionListener { _, id, _ -> if (id == EditorInfo.IME_ACTION_SEND) { submit(); true } else false }
        }
        inputRow.addView(input, LinearLayout.LayoutParams(0, -2, 1f).apply { rightMargin = ui.dp(8) })
        inputRow.addView(Button(a).apply {
            text = "➤"; textSize = 18f; isAllCaps = false; setTextColor(Theme.bg)
            background = ui.rounded(Theme.accent, 14); setOnClickListener { submit() }
        }, LinearLayout.LayoutParams(ui.dp(56), ui.dp(48)))
        c.addView(inputRow, LinearLayout.LayoutParams(-1, -2))

        addBot("Hallo! Frag mich zu OBD, DTC, Wartung, Tuning – oder tippe „Was kannst du?“")
    }

    private fun submit() {
        val t = input?.text?.toString()?.trim().orEmpty()
        if (t.isBlank()) return
        input?.setText(""); send(t)
    }

    private fun send(text: String) {
        msgs.add("user" to text); addBubble("user", text)
        val lower = text.lowercase()
        if (RuleEngine.isActionCommand(lower)) {
            io.submit {
                val reply = try {
                    when {
                        lower.contains("adapter-status") ->
                            if (session.connected) "Verbunden: ${session.deviceName} · ${session.protocol}" else "Nicht verbunden."
                        lower.contains("lies fehler") || lower.contains("fehler auslesen") ->
                            if (!session.connected) "Nicht verbunden." else session.readDtcs().joinToString("\n") { "• $it — ${RuleEngine.describeDtc(it) ?: "?"}" }.ifEmpty { "Keine DTCs." }
                        else ->
                            if (!session.connected) "Nicht verbunden." else session.readLive().entries.joinToString("\n") { (k,v) -> "• $k: ${v?.let { "%.1f".format(it) } ?: "n/a"}" }
                    }
                } catch (e: Exception) { "Fehler: ${e.message}" }
                a.runOnUiThread { addBot(reply) }
            }
        } else {
            val reply = try { ChatRouter.answer(text, context()) } catch (e: Exception) { "Fehler: ${e.message}" }
            addBot(reply)
        }
    }

    private fun context(): ChatContext {
        val p = ui.prefs()
        return ChatContext(
            vin = p.getString("auto_vin", null)?.takeIf { it.isNotBlank() },
            make = p.getString("auto_make", null), model = p.getString("auto_model", null),
            year = p.getString("auto_year", null), live = session.lastLive, connected = session.connected
        )
    }

    private fun addBot(text: String) {
        msgs.add("bot" to text); addBubble("bot", text)
    }

    private fun addBubble(role: String, text: String) {
        val tv = TextView(a).apply {
            this.text = text; textSize = 14f
            setTextColor(if (role == "user") Theme.bg else Theme.white)
            setPadding(ui.dp(14), ui.dp(10), ui.dp(14), ui.dp(10))
            background = ui.rounded(if (role == "user") Theme.accent else Theme.panel, 16)
            maxWidth = (a.resources.displayMetrics.widthPixels * 0.82).toInt()
        }
        val row = LinearLayout(a).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = if (role == "user") Gravity.END else Gravity.START
            setPadding(ui.dp(4), ui.dp(4), ui.dp(4), ui.dp(4))
        }
        row.addView(tv); msgContainer?.addView(row); scroll?.post { scroll?.fullScroll(ScrollView.FOCUS_DOWN) }
    }
}