package com.zeiyan.security

import android.animation.ValueAnimator
import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.content.res.ColorStateList
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.animation.LinearInterpolator
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ImageView
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.Executors

private data class ChatLine(
    val fromUser: Boolean,
    val message: String,
    val isLoading: Boolean = false
)

private class ScanRingView(context: android.content.Context) : View(context) {
    private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 7f * resources.displayMetrics.density
        strokeCap = Paint.Cap.ROUND
        color = Color.rgb(76, 30, 43)
    }
    private val arcPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 7f * resources.displayMetrics.density
        strokeCap = Paint.Cap.ROUND
        color = Color.rgb(255, 45, 78)
    }
    private val innerPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 1.5f * resources.displayMetrics.density
        color = Color.rgb(94, 37, 53)
    }
    private var rotation = 0f
    private val animator = ValueAnimator.ofFloat(0f, 360f).apply {
        duration = 1450L
        repeatCount = ValueAnimator.INFINITE
        interpolator = LinearInterpolator()
        addUpdateListener {
            rotation = it.animatedValue as Float
            invalidate()
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        if (!animator.isStarted) animator.start()
    }

    override fun onDetachedFromWindow() {
        animator.cancel()
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val density = resources.displayMetrics.density
        val side = minOf(width, height).toFloat()
        val radius = side * 0.37f
        val cx = width / 2f
        val cy = height / 2f
        canvas.drawCircle(cx, cy, radius, ringPaint)
        canvas.drawCircle(cx, cy, radius - 13f * density, innerPaint)
        val bounds = RectF(cx - radius, cy - radius, cx + radius, cy + radius)
        canvas.drawArc(bounds, rotation - 90f, 250f, false, arcPaint)
        canvas.drawCircle(cx, cy, 4f * density, arcPaint)
    }
}

private class LoadingDotsView(context: android.content.Context) : View(context) {
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.rgb(255, 45, 78)
    }
    private var phase = 0f
    private val animator = ValueAnimator.ofFloat(0f, 1f).apply {
        duration = 900L
        repeatCount = ValueAnimator.INFINITE
        interpolator = LinearInterpolator()
        addUpdateListener {
            phase = it.animatedValue as Float
            invalidate()
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        if (!animator.isStarted) animator.start()
    }

    override fun onDetachedFromWindow() {
        animator.cancel()
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val density = resources.displayMetrics.density
        for (i in 0..2) {
            val offset = ((phase * 3f - i + 3f) % 3f) / 3f
            dotPaint.alpha = (95 + 160 * (1f - kotlin.math.abs(offset - 0.5f) * 2f)).toInt()
            canvas.drawCircle((8f + i * 13f) * density, height / 2f, 3.5f * density, dotPaint)
        }
    }
}

class MainActivity : Activity() {
    private val executor = Executors.newSingleThreadExecutor()
    private val companion = ZeiyanCompanion()
    private val chatLines = mutableListOf<ChatLine>()
    private var report: ScanReport? = null
    private var scanning = false
    private var scanError: String? = null
    private var reportUploadConsent = false
    private var uploadingReport = false
    private var reportUploadStatus: String? = null
    private var analystPlanSummary: String? = null
    private var adaptiveScanPlan: AdaptiveScanPlan? = null
    private var apkReviewContext: ApkReviewContext? = null
    private var assistantOpen = false
    private var assistantCloudConsent = false
    private var assistantSending = false
    private var assistantStatusText = "MODE LOKAL • AI ONLINE BELUM DIPERIKSA"
    private var assistantStatusLabel: TextView? = null
    private var assistantSendButton: Button? = null
    private var assistantConsentButton: Button? = null
    private var assistantMessagesContainer: LinearLayout? = null
    private var assistantChatScroll: ScrollView? = null

    private val background = Color.rgb(10, 5, 9)
    private val surface = Color.rgb(28, 12, 19)
    private val surfaceAlt = Color.rgb(43, 15, 25)
    private val accent = Color.rgb(255, 45, 78)
    private val primaryText = Color.rgb(255, 239, 242)
    private val mutedText = Color.rgb(190, 151, 163)
    private val warning = Color.rgb(255, 184, 91)
    private val danger = Color.rgb(255, 91, 112)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = background
        window.navigationBarColor = background
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        render()
    }

    private fun render() {
        val scroll = ScrollView(this).apply {
            setBackgroundColor(this@MainActivity.background)
            isFillViewport = true
            clipToPadding = false
        }
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(30))
        }

        page.addView(
            label("ZEIYAN", 31f, accent, true),
            matchWrap()
        )
        page.addView(
            label("SECURITY INTELLIGENCE • DETECTIVE EDITION", 11f, mutedText, true),
            matchWrap()
        )
        val hero = card().apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = GradientDrawable(GradientDrawable.Orientation.TL_BR,
                intArrayOf(Color.rgb(75, 12, 31), Color.rgb(24, 7, 14))).apply {
                cornerRadius = dp(22).toFloat()
                setStroke(dp(1), Color.rgb(150, 35, 61))
            }
        }
        val detectiveArt = ImageView(this).apply {
            setImageBitmap(loadAssetBitmap("conan-main.png"))
            scaleType = ImageView.ScaleType.CENTER_CROP
            contentDescription = "Ilustrasi Conan pada dashboard ZEIYAN"
        }
        hero.addView(detectiveArt, LinearLayout.LayoutParams(dp(104), dp(118)))
        val heroCopy = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        heroCopy.addView(label("CASE FILE • 001", 10f, accent, true))
        heroCopy.addView(space(5))
        heroCopy.addView(label("Halo, Detektif!", 21f, primaryText, true))
        heroCopy.addView(space(5))
        heroCopy.addView(label("Temukan risiko. Periksa bukti. Lindungi perangkat.", 12f, mutedText))
        hero.addView(heroCopy, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        page.addView(hero, matchWrapWithTop(14))
        page.addView(space(10))
        page.addView(
            label(
                "Investigasi keamanan perangkat dimulai dari sini.",
                16f,
                primaryText,
                false
            ),
            matchWrap()
        )
        page.addView(space(16))

        val intro = card()
        intro.addView(label("LOCAL SECURITY CHECK", 11f, accent, true))
        intro.addView(space(8))
        val status = when {
            scanning -> "PEMERIKSAAN SEDANG BERJALAN"
            report != null -> "PEMERIKSAAN SELESAI • " + report!!.scannedAt
            else -> "READY • BELUM ADA PEMERIKSAAN"
        }
        intro.addView(label(status, 13f, primaryText, true))
        intro.addView(space(8))
        intro.addView(
            label(
                "Pemeriksaan lokal tidak diunggah otomatis. Analisis kode hanya mengirim file teks yang dipilih setelah persetujuan.",
                13f,
                mutedText,
                false
            )
        )
        page.addView(intro, matchWrap())
        if (scanning) {
            val scanProgress = card()
            scanProgress.gravity = Gravity.CENTER_HORIZONTAL
            val scanArt = ImageView(this).apply {
                setImageBitmap(loadAssetBitmap("conan-scan.png"))
                scaleType = ImageView.ScaleType.FIT_CENTER
                contentDescription = "Ilustrasi Conan pada halaman pemindai"
            }
            scanProgress.addView(scanArt, LinearLayout.LayoutParams(dp(118), dp(142)))
            scanProgress.addView(ScanRingView(this), LinearLayout.LayoutParams(dp(132), dp(132)))
            scanProgress.addView(space(8))
            scanProgress.addView(label("MEMERIKSA PERANGKAT", 13f, accent, true))
            scanProgress.addView(space(4))
            scanProgress.addView(label("Menganalisis konfigurasi dan indikator lokal...", 11f, mutedText))
            page.addView(scanProgress, matchWrapWithTop(12))
        }
        addAnalysisPipeline(page)

        val scanButton = actionButton(
            if (scanning) "MEMERIKSA..." else "JALANKAN PEMERIKSAAN LOKAL",
            accent,
            Color.rgb(35, 5, 14)
        )
        scanButton.isEnabled = !scanning
        scanButton.setOnClickListener { runScan() }
        page.addView(scanButton, matchWrapWithTop(12))

        val fileButton = actionButton(
            "PERIKSA FILE / ANALISIS APK",
            surfaceAlt,
            primaryText
        )
        fileButton.setOnClickListener {
            startActivity(Intent(this, FileInspectorActivity::class.java))
        }
        page.addView(fileButton, matchWrapWithTop(8))

        val onlineConsentButton = actionButton(
            if (assistantCloudConsent) "IZIN CHAT AI ONLINE AKTIF • CABUT IZIN"
            else "HUBUNGKAN + IZINKAN CHAT AI ONLINE",
            if (assistantCloudConsent) surfaceAlt else accent,
            if (assistantCloudConsent) primaryText else Color.rgb(35, 5, 14)
        )
        onlineConsentButton.setOnClickListener {
            setAssistantOnlineConsent(!assistantCloudConsent)
        }
        assistantConsentButton = onlineConsentButton
        page.addView(onlineConsentButton, matchWrapWithTop(10))

        val serverSettingsButton = actionButton("PENGATURAN SERVER", surfaceAlt, primaryText)
        serverSettingsButton.setOnClickListener {
            startActivity(Intent(this, ServerSettingsActivity::class.java))
        }
        page.addView(serverSettingsButton, matchWrapWithTop(7))

        val permissionCard = card()
        permissionCard.addView(label("PUSAT PERIZINAN & AKSES", 12f, accent, true))
        permissionCard.addView(space(7))
        permissionCard.addView(label(
            "Perluas pemeriksaan dengan memilih folder yang memang ingin diperiksa. Akses dibatasi pada pilihanmu dan bisa dicabut kapan saja.",
            13f, primaryText
        ))
        val permissionCenterButton = actionButton("BUKA PUSAT PERIZINAN", accent, Color.rgb(35, 5, 14))
        permissionCenterButton.setOnClickListener {
            startActivity(Intent(this, PermissionCenterActivity::class.java))
        }
        permissionCard.addView(permissionCenterButton, matchWrapWithTop(9))
        page.addView(permissionCard, matchWrapWithTop(12))

        val codeButton = actionButton(
            "ANALISIS KODE TERPILIH",
            surfaceAlt,
            primaryText
        )
        codeButton.setOnClickListener {
            startActivity(Intent(this, SourceCodeAnalyzerActivity::class.java))
        }
        page.addView(codeButton, matchWrapWithTop(8))

        if (scanError != null) {
            val errorCard = card()
            errorCard.addView(label("PEMERIKSAAN GAGAL", 12f, danger, true))
            errorCard.addView(space(6))
            errorCard.addView(label(scanError ?: "Kesalahan tidak diketahui.", 13f, primaryText))
            page.addView(errorCard, matchWrapWithTop(12))
        }

        val currentReport = report
        if (currentReport != null) {
            addReport(page, currentReport)
        } else {
            val waiting = card()
            waiting.addView(label("APA YANG DIPERIKSA?", 12f, accent, true))
            waiting.addView(space(8))
            waiting.addView(
                label(
                    "Security patch, status kunci layar, ADB, developer options, serta metadata aplikasi yang memiliki ikon peluncur dan izin sensitif yang diberikan.",
                    13f,
                    primaryText
                )
            )
            waiting.addView(space(8))
            waiting.addView(
                label(
                    "Ini pemeriksaan dasar, bukan pemindai isi malware. Cakupan yang belum tersedia akan dijelaskan secara terbuka.",
                    12f,
                    mutedText
                )
            )
            page.addView(waiting, matchWrapWithTop(14))
        }

        page.addView(space(12))
        page.addView(
            label(
                "ZEIYAN 0.3.4-dev • LOCAL + SERVER PREVIEW • Tidak ada jaminan deteksi 100%.",
                11f,
                mutedText
            ),
            matchWrap()
        )

        scroll.addView(page)

        val root = FrameLayout(this)
        root.addView(
            scroll,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        )

        val assistantPanel = createAssistantPanel()
        val panelWidth = minOf(dp(520), resources.displayMetrics.widthPixels - dp(24))
        val panelHeight = minOf(dp(620), resources.displayMetrics.heightPixels - dp(150))
        val panelParams = FrameLayout.LayoutParams(panelWidth, panelHeight, Gravity.CENTER).apply {
            leftMargin = dp(12)
            rightMargin = dp(12)
            topMargin = dp(12)
            bottomMargin = dp(88)
        }
        root.addView(assistantPanel, panelParams)
        assistantPanel.visibility = if (assistantOpen) View.VISIBLE else View.GONE

        val assistantButton = Button(this).apply {
            text = "AI"
            isAllCaps = false
            textSize = 17f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.rgb(35, 5, 14))
            background = rounded(accent, 32)
            elevation = dp(8).toFloat()
            contentDescription = "Buka asisten ZEIYAN"
            setOnClickListener {
                assistantOpen = !assistantOpen
                assistantPanel.visibility = if (assistantOpen) View.VISIBLE else View.GONE
                if (assistantOpen) refreshAssistantMessages()
            }
        }
        root.addView(
            assistantButton,
            FrameLayout.LayoutParams(dp(60), dp(60), Gravity.END or Gravity.BOTTOM).apply {
                rightMargin = dp(16)
                bottomMargin = dp(16)
            }
        )
        setContentView(root)
    }


    /**
     * Shows only states backed by real app/server results. AI and extra scanning
     * remain explicitly unavailable until their engines are implemented.
     */
    private fun addAnalysisPipeline(page: LinearLayout) {
        val pipeline = card()
        pipeline.addView(label("ALUR ANALISIS ZEIYAN", 12f, accent, true))
        pipeline.addView(space(5))
        pipeline.addView(label(
            "Status proses diperbarui dari hasil nyata. Tahap yang belum tersedia tidak ditampilkan sebagai selesai.",
            11f, mutedText
        ))
        pipeline.addView(space(10))

        val serverState = when {
            uploadingReport -> "SEDANG MENGIRIM LAPORAN"
            reportUploadStatus?.startsWith("Terkirim.") == true -> "ANALISIS SERVER SELESAI"
            reportUploadStatus?.startsWith("Pengiriman gagal:") == true -> "PENGIRIMAN GAGAL"
            !BackendSession.hasSession(this) -> "AKSES ONLINE BELUM DIHUBUNGKAN"
            report == null -> "SESI SIAP • MENUNGGU PERSETUJUAN"
            else -> "SIAP • MENUNGGU PERSETUJUAN PENGIRIMAN"
        }
        pipelineStage(pipeline, "1  SERVER / SESI", serverState,
            "Server hanya menerima laporan setelah pengguna memberi persetujuan.")

        val localState = when {
            scanning -> "PEMINDAIAN LOKAL BERJALAN"
            report != null -> "PEMINDAIAN LOKAL SELESAI"
            else -> "MENUNGGU PEMINDAIAN"
        }
        pipelineStage(pipeline, "2  PEMINDAIAN & KORELASI", localState,
            "Aturan lokal dan Threat Correlation Engine memproses bukti yang tersedia.")

        val localPlanState = adaptiveScanPlan?.summary ?: when {
            report == null -> "MENUNGGU HASIL PEMINDAIAN"
            else -> "RENCANA LOKAL BELUM TERSEDIA"
        }
        val serverPlanState = analystPlanSummary
        val additionalState = listOfNotNull(localPlanState, serverPlanState)
            .joinToString(" • ")
        pipelineStage(pipeline, "3  RENCANA TINDAK LANJUT", additionalState,
            "Planner lokal memilih pemeriksaan yang relevan; rencana server menambahkan rekomendasi berbasis laporan yang disetujui pengguna.")

        val adviceState = when {
            assistantSending -> "AI ONLINE SEDANG MEMPROSES"
            assistantStatusText.contains("RESPONS DITERIMA") -> "RESPONS AI ONLINE TERAKHIR DITERIMA"
            assistantCloudConsent -> assistantStatusText
            report == null -> "MENUNGGU BUKTI • CHAT LOKAL SIAP"
            else -> "SARAN BERBASIS ATURAN • CHAT AI ONLINE OPSIONAL"
        }
        pipelineStage(pipeline, "4  SARAN ANALISIS & CHAT AI", adviceState,
            "Asisten lokal selalu tersedia. Chat online memerlukan persetujuan sesi Guest dan konfigurasi provider di server.")

        page.addView(pipeline, matchWrapWithTop(12))
    }

    private fun pipelineStage(
        parent: LinearLayout,
        heading: String,
        state: String,
        detail: String
    ) {
        parent.addView(label(heading, 11f, mutedText, true))
        parent.addView(space(3))
        parent.addView(label(state, 13f, primaryText, true))
        parent.addView(label(detail, 11f, mutedText))
        parent.addView(space(9))
    }

    private fun addReport(page: LinearLayout, data: ScanReport) {
        page.addView(space(16))
        val deviceCard = card()
        deviceCard.addView(label("RINGKASAN PERANGKAT", 12f, accent, true))
        deviceCard.addView(space(8))
        deviceCard.addView(label(data.deviceName, 19f, primaryText, true))
        deviceCard.addView(
            label(
                data.androidVersion + " • API " + data.apiLevel,
                13f,
                mutedText
            )
        )
        deviceCard.addView(space(10))
        deviceCard.addView(label("Security patch: " + data.securityPatch, 13f, primaryText))
        deviceCard.addView(
            label(
                "Aplikasi peluncur terlihat: " + data.visibleLauncherApps,
                13f,
                primaryText
            )
        )
        deviceCard.addView(
            label(
                "Aplikasi dengan izin sensitif aktif: " + data.appsWithGrantedSensitivePermissions,
                13f,
                primaryText
            )
        )
        page.addView(deviceCard, matchWrap())

        val appCard = card()
        appCard.addView(label("APP INTELLIGENCE • INVENTAR LOKAL", 12f, accent, true))
        appCard.addView(space(7))
        appCard.addView(label(
            "Paket terbaca: " + data.appInventory.size +
                " • Memiliki izin sensitif aktif: " + data.appsWithGrantedSensitivePermissions,
            13f, primaryText, true
        ))
        appCard.addView(space(6))
        appCard.addView(label(
            "Daftar diproses di perangkat dan tidak dimasukkan ke laporan postur server. Flag debug, installer tidak diketahui, dan izin sensitif bukan bukti malware.",
            12f, mutedText
        ))
        appCard.addView(space(8))
        data.appInventory.take(80).forEach { app ->
            val flags = mutableListOf<String>()
            if (app.isSystemApp) flags += "SISTEM"
            if (app.isDebuggable) flags += "DEBUGGABLE"
            if (app.grantedSensitivePermissions.isNotEmpty()) {
                flags += "IZIN SENSITIF: " + app.grantedSensitivePermissions.size
            }
            appCard.addView(label(app.label, 14f, primaryText, true))
            appCard.addView(label(app.packageName + " • v" + app.versionName, 10f, mutedText))
            appCard.addView(label(
                (if (flags.isEmpty()) "Tidak ada indikator metadata khusus" else flags.joinToString(" • ")) +
                    " • Installer: " + app.installer +
                    " • Sertifikat SHA-256: " + app.signingCertificateSha256,
                10f, mutedText
            ))
            appCard.addView(space(7))
        }
        if (data.appInventory.size > 80) {
            appCard.addView(label(
                "Menampilkan 80 dari " + data.appInventory.size + " paket. Inventaris lengkap tetap dihitung lokal.",
                11f, warning
            ))
        }
        page.addView(appCard, matchWrapWithTop(12))

        val high = data.findings.count { it.severity == FindingSeverity.HIGH }
        val medium = data.findings.count { it.severity == FindingSeverity.MEDIUM }
        val summary = card()
        summary.addView(label("RINGKASAN TEMUAN", 12f, accent, true))
        summary.addView(space(8))
        val summaryText = if (high > 0 || medium > 0) {
            "Ada " + high + " temuan HIGH dan " + medium + " temuan MEDIUM yang perlu ditinjau."
        } else {
            "Tidak ada temuan HIGH atau MEDIUM pada pemeriksaan lokal ini."
        }
        summary.addView(label(summaryText, 16f, primaryText, true))
        summary.addView(space(6))
        summary.addView(
            label(
                "Status ini hanya merangkum pemeriksaan yang berhasil dilakukan, bukan verdict bahwa perangkat bebas malware.",
                12f,
                mutedText
            )
        )
        page.addView(summary, matchWrapWithTop(12))

        page.addView(space(8))
        page.addView(label("DETAIL PEMERIKSAAN", 12f, accent, true), matchWrap())
        for (finding in data.findings) {
            val item = card()
            val severityColor = when (finding.severity) {
                FindingSeverity.HIGH -> danger
                FindingSeverity.MEDIUM -> warning
                FindingSeverity.LOW -> warning
                FindingSeverity.INFO -> accent
            }
            item.addView(label(finding.category.uppercase(), 10f, mutedText, true))
            item.addView(space(5))
            item.addView(label(finding.title, 16f, primaryText, true))
            item.addView(space(5))
            item.addView(label(finding.severity.label, 11f, severityColor, true))
            item.addView(space(8))
            item.addView(label(finding.explanation, 13f, primaryText))
            item.addView(space(8))
            item.addView(label("BUKTI", 10f, mutedText, true))
            item.addView(label(finding.evidence, 12f, mutedText))
            item.addView(space(8))
            item.addView(label("LANGKAH AMAN", 10f, mutedText, true))
            item.addView(label(finding.recommendation, 12f, primaryText))
            page.addView(item, matchWrapWithTop(10))
        }

        adaptiveScanPlan?.let { addAdaptiveScanPlan(page, it) }

        val shareButton = actionButton("BAGIKAN LAPORAN TEKS", surfaceAlt, primaryText)
        shareButton.setOnClickListener { shareReport(data) }
        page.addView(shareButton, matchWrapWithTop(10))

        val uploadCard = card()
        uploadCard.addView(label("ANALISIS SERVER ZEIYAN", 12f, accent, true))
        uploadCard.addView(space(7))
        uploadCard.addView(
            label(
                "Data yang dikirim: versi Android, API level, tanggal security patch, status kunci layar, developer options, USB debugging, serta kategori, tingkat, judul, dan ringkasan temuan.",
                13f,
                primaryText
            )
        )
        uploadCard.addView(space(6))
        uploadCard.addView(
            label(
                "Tidak dikirim: nama/model perangkat, nama paket aplikasi, file atau hash file, pesan, foto, kontak, maupun source code. Ringkasan dapat memuat hitungan agregat aplikasi, tanpa nama aplikasi. Laporan server disimpan maksimal 7 hari.",
                12f,
                mutedText
            )
        )
        uploadCard.addView(space(8))
        uploadCard.addView(label(
            "Akses online dibuat otomatis saat kamu menyetujui pengiriman. Tidak perlu kode pendaftaran atau akun.",
            12f, mutedText
        ))
        lateinit var uploadButton: Button
        val uploadConsent = CheckBox(this).apply {
            text = "Saya setuju mengirim ringkasan pemeriksaan ini ke server ZEIYAN."
            setTextColor(primaryText)
            buttonTintList = ColorStateList.valueOf(accent)
            textSize = 13f
            isChecked = reportUploadConsent
            setOnCheckedChangeListener { _, checked ->
                reportUploadConsent = checked
                uploadButton.isEnabled = checked && !uploadingReport
            }
        }
        uploadCard.addView(uploadConsent, matchWrapWithTop(8))

        uploadButton = actionButton(
            if (uploadingReport) "MENGIRIM LAPORAN..." else "KIRIM RINGKASAN KE SERVER",
            if (reportUploadConsent && !uploadingReport) accent else surfaceAlt,
            if (reportUploadConsent && !uploadingReport) Color.rgb(35, 5, 14) else mutedText
        )
        uploadButton.isEnabled = reportUploadConsent && !uploadingReport
        uploadButton.setOnClickListener {
            if (!reportUploadConsent || uploadingReport) return@setOnClickListener
            uploadingReport = true
            reportUploadStatus = "Mengirim data yang sudah dijelaskan di atas..."
            render()
            executor.execute {
                val result = runCatching {
                    ZeiyanBackendApi.submitScanReport(this@MainActivity, data)
                }
                runOnUiThread {
                    uploadingReport = false
                    reportUploadConsent = false
                    reportUploadStatus = result.fold(
                        onSuccess = { response ->
                            val analysis = response.optJSONObject("analysis")
                            val plan = response.optJSONObject("analystPlan")
                            val actions = plan?.optJSONArray("actions")
                            val actionCount = actions?.length() ?: 0
                            analystPlanSummary = plan?.optString("summary")
                                ?: "Rencana tindak lanjut belum tersedia."
                            val stored = response.optJSONObject("storedReport")
                            val reportId = stored?.optString("reportId").orEmpty()
                            val score = analysis?.optInt("riskScore", -1) ?: -1
                            val band = analysis?.optString("riskBand").orEmpty()
                            "Terkirim. Skor aturan: $score/100 ($band). Rekomendasi lanjutan: $actionCount. ID laporan: $reportId. Bukan verdict malware."
                        },
                        onFailure = { error ->
                            "Pengiriman gagal: " + (error.message ?: "Kesalahan server.")
                        }
                    )
                    render()
                }
            }
        }
        uploadCard.addView(uploadButton, matchWrapWithTop(8))
        reportUploadStatus?.let {
            uploadCard.addView(space(8))
            uploadCard.addView(label(it, 12f, primaryText))
        }
        page.addView(uploadCard, matchWrapWithTop(12))
    }

    private fun addAdaptiveScanPlan(page: LinearLayout, plan: AdaptiveScanPlan) {
        val planCard = card()
        planCard.addView(label("ADAPTIVE SCANNING ENGINE", 12f, accent, true))
        planCard.addView(space(6))
        planCard.addView(label(plan.summary, 14f, primaryText, true))
        planCard.addView(space(5))
        planCard.addView(label(plan.coverageNote, 11f, mutedText))
        planCard.addView(space(10))

        for (task in plan.tasks) {
            val statusColor = when (task.status) {
                AdaptiveScanStatus.COMPLETED -> accent
                AdaptiveScanStatus.REQUIRES_USER_ACTION -> warning
                AdaptiveScanStatus.NOT_NEEDED -> mutedText
                AdaptiveScanStatus.UNAVAILABLE -> mutedText
            }
            planCard.addView(label(task.title, 13f, primaryText, true))
            planCard.addView(space(3))
            planCard.addView(label(task.status.label, 10f, statusColor, true))
            planCard.addView(space(4))
            planCard.addView(label(task.reason, 11f, mutedText))
            if (task.action != null && !task.actionLabel.isNullOrBlank()) {
                val actionButton = actionButton(task.actionLabel, surfaceAlt, primaryText)
                actionButton.setOnClickListener { runAdaptiveAction(task.action) }
                planCard.addView(actionButton, matchWrapWithTop(6))
            }
            planCard.addView(space(11))
        }

        page.addView(planCard, matchWrapWithTop(12))
    }

    private fun runAdaptiveAction(action: AdaptiveScanAction) {
        when (action) {
            AdaptiveScanAction.OPEN_FILE_INSPECTOR -> {
                startActivityForResult(
                    Intent(this, FileInspectorActivity::class.java),
                    REQUEST_APK_REVIEW
                )
            }
            AdaptiveScanAction.OPEN_SYSTEM_UPDATES -> {
                openSettingsScreen("android.settings.SYSTEM_UPDATE_SETTINGS")
            }
            AdaptiveScanAction.OPEN_SECURITY_SETTINGS -> {
                openSettingsScreen(android.provider.Settings.ACTION_SECURITY_SETTINGS)
            }
            AdaptiveScanAction.OPEN_DEVELOPER_OPTIONS -> {
                openSettingsScreen("android.settings.APPLICATION_DEVELOPMENT_SETTINGS")
            }
        }
    }

    private fun openSettingsScreen(action: String) {
        try {
            startActivity(Intent(action))
        } catch (_: Exception) {
            startActivity(Intent(android.provider.Settings.ACTION_SETTINGS))
        }
    }

    private fun createAssistantPanel(): LinearLayout {
        val panel = card().apply {
            elevation = dp(14).toFloat()
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val chatArt = ImageView(this).apply {
            setImageBitmap(loadAssetBitmap("conan-chat.png"))
            scaleType = ImageView.ScaleType.CENTER_CROP
            contentDescription = "Ilustrasi Conan pada AI chat"
        }
        header.addView(chatArt, LinearLayout.LayoutParams(dp(54), dp(54)).apply {
            marginEnd = dp(10)
        })
        val heading = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        heading.addView(label("ZEIYAN ASSISTANT", 14f, accent, true))
        heading.addView(space(3))
        val statusLabel = label(assistantStatusText, 11f, mutedText, true)
        heading.addView(statusLabel)
        assistantStatusLabel = statusLabel
        header.addView(
            heading,
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        )

        val closeButton = actionButton("TUTUP", surfaceAlt, primaryText).apply {
            textSize = 10f
            minHeight = dp(40)
            setOnClickListener {
                assistantOpen = false
                panel.visibility = View.GONE
            }
        }
        header.addView(
            closeButton,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(42))
        )
        panel.addView(header, matchWrap())
        panel.addView(space(7))
        panel.addView(
            label(
                "Saat diizinkan, pesan dan ringkasan keamanan dikirim ke server ZEIYAN serta penyedia AI. Server ZEIYAN tidak menyimpan riwayat chat. Jangan kirim sandi, OTP, atau data pribadi.",
                10f,
                mutedText
            ),
            matchWrap()
        )

        panel.addView(
            label(
                if (assistantCloudConsent) "IZIN ONLINE AKTIF • Pesan dikirim ke AI saat kamu menekan Kirim."
                else "MODE LOKAL • Aktifkan izin dari tombol utama untuk memakai AI online.",
                10f,
                if (assistantCloudConsent) accent else mutedText,
                true
            ),
            matchWrapWithTop(6)
        )



        val transcriptScroll = ScrollView(this).apply {
            isFillViewport = true
            clipToPadding = false
            background = rounded(surfaceAlt, 14)
            setPadding(dp(10), dp(10), dp(10), dp(10))
        }
        val transcript = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(5), dp(5), dp(5), dp(5))
        }
        transcriptScroll.addView(
            transcript,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )
        assistantMessagesContainer = transcript
        assistantChatScroll = transcriptScroll
        panel.addView(
            transcriptScroll,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            ).apply {
                topMargin = dp(9)
                bottomMargin = dp(9)
            }
        )

        val composer = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val input = EditText(this).apply {
            hint = "Tanya kondisi perangkat..."
            filters = arrayOf(android.text.InputFilter.LengthFilter(2000))
            setHintTextColor(mutedText)
            setTextColor(primaryText)
            textSize = 16f
            minLines = 2
            maxLines = 4
            imeOptions = EditorInfo.IME_ACTION_SEND
            setSingleLine(false)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            background = rounded(surfaceAlt, 11)
        }
        composer.addView(
            input,
            LinearLayout.LayoutParams(0, dp(62), 1f).apply {
                marginEnd = dp(8)
            }
        )

        val sendButton = actionButton("KIRIM", accent, Color.rgb(35, 5, 14)).apply {
            minHeight = dp(58)
            textSize = 13f
            isEnabled = !assistantSending
        }
        assistantSendButton = sendButton
        val sendQuestion: () -> Unit = sendQuestion@{
            val question = input.text?.toString()?.trim().orEmpty()
            if (question.isEmpty() || assistantSending) return@sendQuestion

            input.setText("")
            chatLines += ChatLine(true, question)
            while (chatLines.size > 40) chatLines.removeAt(0)

            if (!assistantCloudConsent) {
                assistantStatusText = "MODE LOKAL • CHAT TIDAK DIKIRIM"
                assistantStatusLabel?.text = assistantStatusText
                chatLines += ChatLine(false, companion.reply(question, report, analystPlanSummary, apkReviewContext))
                refreshAssistantMessages()
                return@sendQuestion
            }

            val requestHistory = chatLines.takeLast(12).map { line ->
                ZeiyanChatTurn(if (line.fromUser) "user" else "assistant", line.message)
            }
            val securityContext = buildAssistantSecurityContext()
            val pendingLine = ChatLine(false, "", isLoading = true)
            chatLines += pendingLine
            assistantSending = true
            assistantStatusText = "AI ONLINE • SEDANG MEMPROSES"
                assistantStatusLabel?.text = assistantStatusText
            assistantSendButton?.isEnabled = false
            refreshAssistantMessages()

            executor.execute {
                val result = runCatching {
                    ZeiyanBackendApi.chat(this@MainActivity, requestHistory, securityContext)
                }
                runOnUiThread {
                    if (chatLines.lastOrNull() == pendingLine) chatLines.removeAt(chatLines.lastIndex)
                    val onlineReply = result.getOrNull()?.optString("reply")?.trim().orEmpty()
                    if (result.isSuccess && onlineReply.isNotEmpty()) {
                        val provider = result.getOrNull()?.optString("provider", "AI")?.uppercase(java.util.Locale.ROOT) ?: "AI"
                        val model = result.getOrNull()?.optString("model", "")?.take(48).orEmpty()
                        assistantStatusText = if (model.isNotBlank()) {
                            "AI ONLINE • RESPONS DITERIMA • $provider / $model"
                        } else {
                            "AI ONLINE • RESPONS DITERIMA • $provider"
                        }
                        assistantStatusLabel?.text = assistantStatusText
                        chatLines += ChatLine(false, onlineReply)
                    } else {
                        // Keep the online consent/session active on transient failures.
                        // Never silently replace an online answer with a local one.
                        assistantStatusText = "AI ONLINE • GAGAL SEMENTARA • IZIN TETAP AKTIF"
                        assistantStatusLabel?.text = assistantStatusText
                        val reason = result.exceptionOrNull()?.message ?: "Respons AI kosong atau tidak valid."
                        input.setText(question)
                        input.setSelection(input.text?.length ?: 0)
                        chatLines += ChatLine(
                            false,
                            "Pesan belum berhasil dijawab oleh AI online: $reason\n\nKoneksi online dan izin tetap aktif. Pesanmu dikembalikan ke kolom ketik agar bisa dicoba lagi."
                        )
                    }
                    assistantSending = false
                    assistantSendButton?.isEnabled = true
                    while (chatLines.size > 40) chatLines.removeAt(0)
                    refreshAssistantMessages()
                }
            }
        }
        sendButton.setOnClickListener { sendQuestion() }
        input.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_SEND) {
                sendButton.performClick()
                true
            } else {
                false
            }
        }
        composer.addView(
            sendButton,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(62))
        )
        panel.addView(composer, matchWrap())
        refreshAssistantMessages()
        return panel
    }

    // Every online turn receives one bounded snapshot of the latest app state.
    private fun buildAssistantSecurityContext(): String =
        AssistantContextEngine.build(
            report = report,
            adaptivePlan = adaptiveScanPlan,
            apkReview = apkReviewContext,
            analystPlanSummary = analystPlanSummary,
            scanning = scanning,
            scanError = scanError
        )

    private fun refreshAssistantMessages() {
        val container = assistantMessagesContainer ?: return
        container.removeAllViews()

        if (chatLines.isEmpty()) {
            container.addView(
                label(
                    "Halo! Tanyakan arti temuan, security patch, ADB, izin aplikasi, atau batas pemeriksaan ZEIYAN.",
                    15f,
                    primaryText
                ),
                matchWrap()
            )
        } else {
            chatLines.takeLast(20).forEach { line ->
                val bubble = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    background = rounded(
                        if (line.fromUser) Color.rgb(91, 17, 38) else surface,
                        12
                    )
                    setPadding(dp(14), dp(12), dp(14), dp(12))
                }
                bubble.addView(
                    label(
                        if (line.fromUser) "KAMU" else "ZEIYAN",
                        9f,
                        if (line.fromUser) accent else mutedText,
                        true
                    )
                )
                bubble.addView(space(3))
                if (line.isLoading) {
                    bubble.addView(label("ZEIYAN SEDANG MENYIAPKAN JAWABAN", 9f, mutedText, true))
                    bubble.addView(LoadingDotsView(this), LinearLayout.LayoutParams(dp(48), dp(18)))
                } else {
                    bubble.addView(label(line.message, 15f, primaryText))
                }
                container.addView(
                    bubble,
                    matchWrapWithTop(6).apply { width = ViewGroup.LayoutParams.MATCH_PARENT }
                )
            }
        }

        assistantChatScroll?.post {
            assistantChatScroll?.fullScroll(View.FOCUS_DOWN)
        }
    }

    @Deprecated("Platform activity result callback retained for broad Android compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_APK_REVIEW || resultCode != RESULT_OK || data == null) return
        val currentReport = report ?: return
        val packageName = data.getStringExtra(FileInspectorActivity.EXTRA_APK_PACKAGE) ?: "Tidak diketahui"
        apkReviewContext = ApkReviewContext(
            packageName = packageName,
            score = data.getIntExtra(FileInspectorActivity.EXTRA_APK_SCORE, 0),
            riskBand = data.getStringExtra(FileInspectorActivity.EXTRA_APK_RISK_BAND) ?: "TIDAK DIKETAHUI",
            evidenceStrength = data.getStringExtra(FileInspectorActivity.EXTRA_APK_EVIDENCE) ?: "TERBATAS",
            matchedSignals = data.getStringArrayListExtra(FileInspectorActivity.EXTRA_APK_SIGNALS).orEmpty(),
            correlatedPatterns = data.getStringArrayListExtra(FileInspectorActivity.EXTRA_APK_PATTERNS).orEmpty(),
            coverageNote = data.getStringExtra(FileInspectorActivity.EXTRA_APK_COVERAGE) ?: "Cakupan tidak tersedia."
        )
        adaptiveScanPlan = AdaptiveScanPlanner.build(currentReport, apkReviewContext)
        render()
    }

    private fun setAssistantOnlineConsent(enabled: Boolean) {
        assistantCloudConsent = enabled
        assistantConsentButton?.apply {
            text = if (enabled) "IZIN CHAT AI ONLINE AKTIF • CABUT IZIN"
            else "HUBUNGKAN + IZINKAN CHAT AI ONLINE"
            setBackgroundTintList(ColorStateList.valueOf(if (enabled) surfaceAlt else accent))
            setTextColor(if (enabled) primaryText else Color.rgb(35, 5, 14))
        }
        assistantStatusText = if (enabled) "MENGAKTIFKAN AKSES ONLINE..." else "MODE LOKAL • CHAT TIDAK DIKIRIM"
        assistantStatusLabel?.text = assistantStatusText
        if (!enabled) {
            refreshAssistantMessages()
            return
        }
        executor.execute {
            val result = runCatching {
                ZeiyanBackendApi.health(this@MainActivity).also {
                    ZeiyanBackendApi.ensureGuestSession(this@MainActivity)
                }
            }
            runOnUiThread {
                if (!assistantCloudConsent) return@runOnUiThread
                val health = result.getOrNull()
                assistantStatusText = when {
                    result.isFailure -> "SERVER TIDAK TERJANGKAU • MODE LOKAL TETAP SIAP"
                    health?.optBoolean("aiEnabled", false) == true -> {
                        val provider = health.optString("aiProvider", "cloud").uppercase(java.util.Locale.ROOT)
                        val failover = if (health.optBoolean("aiProviderFailover", false)) " • FAILOVER AKTIF" else ""
                        "$provider TERKONFIGURASI$failover • SIAP"
                    }
                    else -> "TERHUBUNG • PROVIDER AI BELUM DIKONFIGURASI"
                }
                assistantStatusLabel?.text = assistantStatusText
            }
        }
        refreshAssistantMessages()
    }

    private fun runScan() {
        if (scanning) return
        scanning = true
        scanError = null
        reportUploadConsent = false
        reportUploadStatus = null
        analystPlanSummary = null
        adaptiveScanPlan = null
        apkReviewContext = null
        render()
        executor.execute {
            try {
                val result = SecurityScanner.scan(applicationContext)
                val plan = AdaptiveScanPlanner.build(result, apkReviewContext)
                runOnUiThread {
                    report = result
                    adaptiveScanPlan = plan
                    scanning = false
                    render()
                }
            } catch (error: Exception) {
                runOnUiThread {
                    adaptiveScanPlan = null
                    scanError = error.localizedMessage ?: "Terjadi kesalahan saat membaca status perangkat."
                    scanning = false
                    render()
                }
            }
        }
    }

    private fun shareReport(data: ScanReport) {
        val lines = mutableListOf<String>()
        lines += "ZEIYAN 0.3.0-dev - LAPORAN PEMERIKSAAN LOKAL"
        lines += "Waktu: " + data.scannedAt
        lines += "Perangkat: " + data.deviceName
        lines += data.androidVersion + " (API " + data.apiLevel + ")"
        lines += "Security patch: " + data.securityPatch
        lines += "Aplikasi peluncur terlihat: " + data.visibleLauncherApps
        lines += "Aplikasi dengan izin sensitif aktif: " + data.appsWithGrantedSensitivePermissions
        lines += ""
        for (finding in data.findings) {
            lines += "[" + finding.severity.label + "] " + finding.title
            lines += finding.explanation
            lines += "Bukti: " + finding.evidence
            lines += "Langkah aman: " + finding.recommendation
            lines += ""
        }
        lines += "Catatan: pemeriksaan ini terbatas dan bukan jaminan bebas malware."
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Laporan ZEIYAN")
            putExtra(Intent.EXTRA_TEXT, lines.joinToString("\n"))
        }
        startActivity(Intent.createChooser(intent, "Bagikan laporan ZEIYAN"))
    }

    private fun loadAssetBitmap(fileName: String) =
        runCatching {
            assets.open(fileName).use { BitmapFactory.decodeStream(it) }
        }.getOrNull()

    private fun card(): LinearLayout {
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                intArrayOf(surfaceAlt, surface)
            ).apply {
                cornerRadius = dp(18).toFloat()
                setStroke(dp(1), Color.rgb(91, 31, 48))
            }
            setPadding(dp(16), dp(15), dp(16), dp(15))
        }
    }

    private fun label(
        value: String,
        size: Float,
        color: Int,
        bold: Boolean = false
    ): TextView {
        return TextView(this).apply {
            text = value
            textSize = size
            setTextColor(color)
            if (bold) setTypeface(typeface, Typeface.BOLD)
            setLineSpacing(dp(2).toFloat(), 1.0f)
        }
    }

    private fun actionButton(value: String, fill: Int, textColor: Int): Button {
        return Button(this).apply {
            text = value
            isAllCaps = false
            textSize = 13f
            setTextColor(textColor)
            background = GradientDrawable().apply {
                setColor(fill)
                cornerRadius = dp(14).toFloat()
                setStroke(dp(1), if (fill == accent) Color.rgb(255, 112, 137) else Color.rgb(111, 36, 57))
            }
            minHeight = dp(50)
            elevation = dp(2).toFloat()
        }
    }

    private fun rounded(color: Int, radius: Int): GradientDrawable {
        return GradientDrawable().apply {
            setColor(color)
            cornerRadius = dp(radius).toFloat()
        }
    }

    private fun space(height: Int): TextView {
        return TextView(this).apply { this.height = dp(height) }
    }

    private fun dp(value: Int): Int {
        return (value * resources.displayMetrics.density).toInt()
    }

    private fun matchWrap(): LinearLayout.LayoutParams {
        return LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        )
    }

    private fun matchWrapWithTop(top: Int): LinearLayout.LayoutParams {
        return matchWrap().apply { topMargin = dp(top) }
    }

    companion object {
        private const val REQUEST_APK_REVIEW = 4207
    }

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }
}
