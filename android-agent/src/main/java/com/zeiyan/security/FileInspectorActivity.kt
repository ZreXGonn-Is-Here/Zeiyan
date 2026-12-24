package com.zeiyan.security

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.database.Cursor
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

private data class DexTriageResult(
    val groups: Map<String, List<String>>,
    val urls: List<String>,
    val scannedEntries: Int,
    val scannedBytes: Long,
    val error: String? = null
)

/** User-initiated local file hashing and static APK metadata inspection. */
class FileInspectorActivity : Activity() {
    private val bg = Color.rgb(10, 17, 26)
    private val cardColor = Color.rgb(18, 30, 42)
    private val accent = Color.rgb(109, 224, 203)
    private val mainText = Color.rgb(234, 241, 247)
    private val muted = Color.rgb(148, 168, 185)
    private lateinit var resultText: TextView
    private lateinit var sendResultButton: Button
    @Volatile private var lastApkAssessment: ThreatAssessment? = null
    @Volatile private var lastApkPackageName: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "ZEIYAN • Pemeriksaan File"
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(22), dp(18), dp(28))
            setBackgroundColor(bg)
        }
        page.addView(text("PEMERIKSAAN FILE & APK", 22f, accent, true), match())
        page.addView(space(8))
        page.addView(text(
            "Pilih file melalui pemilih dokumen Android. Untuk APK, ZEIYAN membaca metadata paket, izin, komponen, dan sertifikat tanpa memasang atau menjalankannya.",
            14f, mainText
        ), match())
        page.addView(space(12))
        page.addView(text(
            "Batas ukuran 150 MiB. Analisis dilakukan lokal; file tidak diunggah, diubah, dipasang, atau dieksekusi. Hasil statis bukan jaminan deteksi malware.",
            12f, muted
        ), match())
        val choose = Button(this).apply {
            text = "PILIH FILE / APK"
            isAllCaps = false
            setTextColor(Color.rgb(7, 24, 28))
            backgroundTintList = android.content.res.ColorStateList.valueOf(accent)
            setOnClickListener { chooseFile() }
        }
        page.addView(choose, matchTop(16))
        resultText = text("Belum ada file yang dipilih. Pemeriksaan hanya dimulai setelah kamu memilih file.", 14f, mainText)
        val resultCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(15), dp(15), dp(15), dp(15))
            background = rounded(cardColor, 16)
            addView(resultText, match())
        }
        page.addView(resultCard, matchTop(16))
        sendResultButton = Button(this).apply {
            text = "KIRIM HASIL KE DASHBOARD"
            isAllCaps = false
            setTextColor(Color.rgb(7, 24, 28))
            backgroundTintList = android.content.res.ColorStateList.valueOf(accent)
            visibility = ViewGroup.GONE
            setOnClickListener {
                val assessment = lastApkAssessment ?: return@setOnClickListener
                val result = Intent().apply {
                    putExtra(EXTRA_APK_PACKAGE, lastApkPackageName ?: "Tidak diketahui")
                    putExtra(EXTRA_APK_SCORE, assessment.score)
                    putExtra(EXTRA_APK_RISK_BAND, assessment.riskBand)
                    putExtra(EXTRA_APK_EVIDENCE, assessment.evidenceStrength)
                    putStringArrayListExtra(EXTRA_APK_SIGNALS, ArrayList(assessment.matchedSignals))
                    putStringArrayListExtra(EXTRA_APK_PATTERNS, ArrayList(assessment.correlatedPatterns))
                    putExtra(EXTRA_APK_COVERAGE, assessment.coverageNote)
                }
                setResult(Activity.RESULT_OK, result)
                finish()
            }
        }
        page.addView(sendResultButton, matchTop(10))
        setContentView(ScrollView(this).apply { addView(page) })
    }

    private fun chooseFile() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        startActivityForResult(intent, REQUEST_FILE)
    }

    @Deprecated("Platform document-picker callback retained for broad Android compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_FILE || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        lastApkAssessment = null
        lastApkPackageName = null
        sendResultButton.visibility = ViewGroup.GONE
        resultText.text = "Memeriksa file yang dipilih..."
        Thread {
            val result = runCatching { inspect(uri) }
            runOnUiThread {
                resultText.text = result.getOrElse {
                    "Pemeriksaan tidak selesai. ${it.message ?: "File tidak dapat dibaca."}"
                }
                sendResultButton.visibility =
                    if (result.isSuccess && lastApkAssessment != null) ViewGroup.VISIBLE else ViewGroup.GONE
            }
        }.start()
    }

    private fun inspect(uri: Uri): String {
        lastApkAssessment = null
        lastApkPackageName = null
        val name = queryName(uri) ?: "Nama file tidak tersedia"
        val isApk = name.lowercase().endsWith(".apk")
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        val maxBytes = 150L * 1024L * 1024L
        val tempApk = if (isApk) File.createTempFile("zeiyan-apk-", ".apk", cacheDir) else null
        try {
            val output = tempApk?.outputStream()
            val input = contentResolver.openInputStream(uri)
                ?: error("Android tidak dapat membuka file ini.")
            input.use { source ->
                output?.use { target ->
                    val buffer = ByteArray(8192)
                    while (true) {
                        val count = source.read(buffer)
                        if (count < 0) break
                        total += count
                        require(total <= maxBytes) {
                            "Ukuran file melebihi batas 150 MiB. Pemeriksaan dihentikan."
                        }
                        digest.update(buffer, 0, count)
                        target.write(buffer, 0, count)
                    }
                } ?: run {
                    val buffer = ByteArray(8192)
                    while (true) {
                        val count = source.read(buffer)
                        if (count < 0) break
                        total += count
                        require(total <= maxBytes) {
                            "Ukuran file melebihi batas 150 MiB. Pemeriksaan dihentikan."
                        }
                        digest.update(buffer, 0, count)
                    }
                }
            }
            val hash = digest.digest().joinToString("") { "%02x".format(it) }
            val base = "FILE DIPERIKSA\n\nNama: $name\nUkuran dibaca: $total byte\nSHA-256:\n$hash"
            return if (isApk && tempApk != null) base + "\n\n" + analyzeApk(tempApk)
            else base + "\n\nINTERPRETASI\nHash adalah sidik jari digital file. Hash belum dibandingkan dengan database ancaman, jadi belum menjadi verdict aman/berbahaya."
        } finally {
            tempApk?.delete()
        }
    }

    @Suppress("DEPRECATION")
    private fun analyzeApk(apk: File): String {
        val flags = (PackageManager.GET_PERMISSIONS or
            PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS or
            if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
            else PackageManager.GET_SIGNATURES).toLong()
        val info = if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getPackageArchiveInfo(
                apk.absolutePath,
                PackageManager.PackageInfoFlags.of(flags)
            )
        } else {
            packageManager.getPackageArchiveInfo(apk.absolutePath, flags.toInt())
        } ?: return "APK STATIC ANALYSIS\nFormat APK tidak dapat dibaca PackageManager. File tidak dijalankan."

        val appInfo = info.applicationInfo
        val packageName = info.packageName ?: "Tidak tersedia"
        val version = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode.toString()
            else info.versionCode.toString()
        val requested = info.requestedPermissions.orEmpty().distinct()
        val dangerous = requested.filter { permission ->
            runCatching {
                packageManager.getPermissionInfo(permission, 0).protectionLevel and
                    android.content.pm.PermissionInfo.PROTECTION_DANGEROUS != 0
            }.getOrDefault(false)
        }
        val activities = info.activities.orEmpty()
        val services = info.services.orEmpty()
        val receivers = info.receivers.orEmpty()
        val providers = info.providers.orEmpty()
        val exportedWithoutPermission = (
            activities.filter { it.exported && it.permission.isNullOrBlank() }.size +
            services.filter { it.exported && it.permission.isNullOrBlank() }.size +
            receivers.filter { it.exported && it.permission.isNullOrBlank() }.size +
            providers.filter { it.exported && it.readPermission.isNullOrBlank() && it.writePermission.isNullOrBlank() }.size
        )
        val debuggable = appInfo != null &&
            (appInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val certs = runCatching {
            val signatures = if (Build.VERSION.SDK_INT >= 28) {
                info.signingInfo?.apkContentsSigners
            } else {
                @Suppress("DEPRECATION")
                info.signatures
            }
            signatures.orEmpty().map { signature ->
                MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())
                    .joinToString("") { "%02x".format(it) }
            }.distinct()
        }.getOrDefault(emptyList())

        val triage = inspectDexIndicators(apk)
        val assessment = ThreatCorrelationEngine.assess(
            requestedPermissions = requested,
            debuggable = debuggable,
            exportedWithoutPermission = exportedWithoutPermission,
            dexGroups = triage.groups,
            urlCount = triage.urls.size,
            dexFilesScanned = triage.scannedEntries,
            dexScanError = triage.error
        )
        lastApkAssessment = assessment
        lastApkPackageName = packageName
        val notes = mutableListOf<String>()
        if (debuggable) notes += "Build APK mengaktifkan debuggable; lazim pada build pengembangan."
        if (dangerous.isNotEmpty()) notes += "APK meminta ${dangerous.size} izin kategori dangerous. Periksa kesesuaiannya dengan fungsi aplikasi."
        if (exportedWithoutPermission > 0) notes += "$exportedWithoutPermission komponen exported tidak mendeklarasikan permission pembatas pada metadata yang diperiksa. Tinjau intent-filter dan desain aksesnya."
        if (certs.isEmpty()) notes += "Sertifikat penandatangan tidak berhasil dibaca."
        if (notes.isEmpty()) notes += "Tidak ada indikator statis sederhana dari aturan dasar ini. Itu bukan bukti APK aman."

        return buildString {
            append("APK STATIC ANALYSIS\n")
            append("Package: $packageName\nVersi: $version\n")
            append("Debuggable: $debuggable\n")
            append("Izin diminta: ${requested.size}\n")
            append("Izin kategori dangerous: ${dangerous.size}\n")
            append("Activity / Service / Receiver / Provider: ${activities.size} / ${services.size} / ${receivers.size} / ${providers.size}\n")
            append("Komponen exported tanpa permission eksplisit: $exportedWithoutPermission\n")
            append("Sertifikat SHA-256:\n")
            append(if (certs.isEmpty()) "Tidak tersedia" else certs.joinToString("\n"))
            append("\n\nIZIN YANG DIMINTA\n")
            append(if (requested.isEmpty()) "Tidak ada metadata izin." else requested.joinToString("\n"))
            append("\n\nANTI-EVASION & BEHAVIOR TRIAGE\n")
            append(formatDexTriage(triage))
            append("\n\nTHREAT CORRELATION • ENGINE v1\n")
            append("Skor prioritas: ${assessment.score}/100 • ${assessment.riskBand}\n")
            append("Kekuatan bukti: ${assessment.evidenceStrength}\n")
            append(assessment.coverageNote + "\n")
            append(assessment.explanation + "\n")
            append("Pola berkorelasi:\n")
            if (assessment.correlatedPatterns.isEmpty()) append("• Belum ada pola gabungan yang cocok dengan aturan v1.\n")
            else assessment.correlatedPatterns.forEach { append("• " + it + "\n") }
            append("Indikator pendukung:\n")
            if (assessment.matchedSignals.isEmpty()) append("• Tidak ada indikator yang cocok dengan aturan v1.\n")
            else assessment.matchedSignals.forEach { append("• " + it + "\n") }
            append("Catatan: skor adalah prioritas pemeriksaan, bukan probabilitas malware atau vonis. Verifikasi sumber APK dan kecocokan izin dengan fungsi aplikasi.\n")
            append("\nCATATAN ANALISIS\n")
            append(notes.joinToString("\n• ", prefix = "• "))
            append("\n\nBatasan: pemeriksaan ini membaca metadata dan string DEX terbatas, bukan menjalankan APK atau membuktikan perilaku runtime. String dapat tidak terpakai, diobfuscate, atau dimiliki aplikasi sah. Temuan perlu korelasi dan verifikasi; APK tidak dipasang atau dijalankan.")
        }
    }

    /** Bounded static DEX-string triage; APK code is never loaded or executed. */
    private fun inspectDexIndicators(apk: File): DexTriageResult {
        val groups = linkedMapOf(
            "Anti-analysis / environment checks" to listOf("isdebuggerconnected", "tracerpid", "ro.kernel.qemu", "generic_x86", "test-keys", "frida", "xposed", "substrate"),
            "Dynamic code loading" to listOf("dalvik.system.dexclassloader", "dalvik.system.inmemorydexclassloader", "pathclassloader", "dexfile.load", "loadclass"),
            "Sensitive control surfaces" to listOf("bind_accessibility_service", "accessibilityservice", "deviceadminreceiver", "system_alert_window", "request_install_packages"),
            "Boot / background activation" to listOf("boot_completed", "quickboot_poweron", "foreground_service"),
            "Redirection / remote content handling" to listOf("intent.action_view", "intent.parseuri", "webview.loadurl", "startactivity", "httpurlconnection", "okhttp")
        )
        val found = linkedMapOf<String, List<String>>()
        val urls = linkedSetOf<String>()
        var scannedEntries = 0
        var scannedBytes = 0L
        val maxEntries = 300
        val maxEntryBytes = 8L * 1024L * 1024L
        val maxTotalBytes = 24L * 1024L * 1024L
        val urlPattern = Regex("""https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{1,180}""", RegexOption.IGNORE_CASE)

        runCatching {
            ZipFile(apk).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements() && scannedEntries < maxEntries && scannedBytes < maxTotalBytes) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory || !entry.name.matches(Regex("""classes(\d+)?\.dex"""))) continue
                    if (entry.size > maxEntryBytes || entry.size < 0) continue
                    scannedEntries++
                    val remaining = (maxTotalBytes - scannedBytes).coerceAtMost(maxEntryBytes).toInt()
                    val bytes = zip.getInputStream(entry).use { input ->
                        val out = java.io.ByteArrayOutputStream()
                        val buffer = ByteArray(8192)
                        var countTotal = 0
                        while (countTotal < remaining) {
                            val count = input.read(buffer, 0, minOf(buffer.size, remaining - countTotal))
                            if (count < 0) break
                            out.write(buffer, 0, count)
                            countTotal += count
                        }
                        out.toByteArray()
                    }
                    scannedBytes += bytes.size
                    val dexText = bytes.toString(Charsets.ISO_8859_1).lowercase()
                    for ((group, indicators) in groups) {
                        val matches = indicators.filter { dexText.contains(it) }
                        if (matches.isNotEmpty()) found[group] = (found[group].orEmpty() + matches).distinct()
                    }
                    urlPattern.findAll(bytes.toString(Charsets.ISO_8859_1)).take(12).forEach { urls += it.value.take(180) }
                }
            }
        }.onFailure {
            return DexTriageResult(
                groups = found.toMap(),
                urls = urls.toList(),
                scannedEntries = scannedEntries,
                scannedBytes = scannedBytes,
                error = it.message ?: "arsip tidak terbaca"
            )
        }

        return DexTriageResult(
            groups = found.toMap(),
            urls = urls.toList(),
            scannedEntries = scannedEntries,
            scannedBytes = scannedBytes
        )
    }

    private fun formatDexTriage(triage: DexTriageResult): String = buildString {
        append("DEX dipindai: " + triage.scannedEntries + " file; data dibaca: " + triage.scannedBytes + " byte. Batas: 300 entry / 24 MiB.\n")
        if (triage.error != null) {
            append("DEX tidak dapat diperiksa secara lengkap: " + triage.error + ".\n")
        } else if (triage.groups.isEmpty()) {
            append("Tidak ditemukan string indikator dari daftar triage ini. Ini bukan bukti tidak ada teknik penghindaran.\n")
        } else {
            for ((group, matches) in triage.groups) {
                append("• " + group + ": " + matches.joinToString(", ") + "\n")
            }
        }
        if (triage.urls.isNotEmpty()) {
            append("URL literal yang ditemukan (maks. 12):\n")
            append(triage.urls.joinToString("\n"))
            append("\nCatatan: URL dapat berupa endpoint sah, dokumentasi, atau string tidak aktif; perlu pemeriksaan reputasi dan konteks.")
        }
        append("\nInterpretasi: indikator hanya petunjuk statis. Aplikasi sah juga dapat memakai pemuatan dinamis, WebView, Accessibility, atau pemeriksaan lingkungan.")
    }

    private fun queryName(uri: Uri): String? {
        var cursor: Cursor? = null
        return try {
            cursor = contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            if (cursor != null && cursor.moveToFirst()) cursor.getString(cursor.getColumnIndexOrThrow(OpenableColumns.DISPLAY_NAME)) else null
        } finally {
            cursor?.close()
        }
    }

    private fun text(value: String, size: Float, color: Int, bold: Boolean = false) = TextView(this).apply {
        text = value
        textSize = size
        setTextColor(color)
        if (bold) setTypeface(typeface, Typeface.BOLD)
        setLineSpacing(dp(3).toFloat(), 1f)
    }
    private fun space(h: Int) = TextView(this).apply { height = dp(h) }
    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    private fun match() = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
    private fun matchTop(top: Int) = match().apply { topMargin = dp(top) }
    private fun rounded(color: Int, radius: Int) = GradientDrawable().apply { setColor(color); cornerRadius = dp(radius).toFloat() }

    companion object {
        private const val REQUEST_FILE = 4102
        const val EXTRA_APK_PACKAGE = "zeiyan.apk.package"
        const val EXTRA_APK_SCORE = "zeiyan.apk.score"
        const val EXTRA_APK_RISK_BAND = "zeiyan.apk.risk_band"
        const val EXTRA_APK_EVIDENCE = "zeiyan.apk.evidence"
        const val EXTRA_APK_SIGNALS = "zeiyan.apk.signals"
        const val EXTRA_APK_PATTERNS = "zeiyan.apk.patterns"
        const val EXTRA_APK_COVERAGE = "zeiyan.apk.coverage"
    }
}
