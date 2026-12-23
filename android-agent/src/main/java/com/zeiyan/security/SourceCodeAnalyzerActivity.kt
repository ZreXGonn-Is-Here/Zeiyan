package com.zeiyan.security

import android.app.Activity
import android.content.Intent
import android.database.Cursor
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.util.concurrent.Executors

class SourceCodeAnalyzerActivity : Activity() {
    private val executor = Executors.newSingleThreadExecutor()
    private val background = Color.rgb(10, 17, 26)
    private val surface = Color.rgb(18, 30, 42)
    private val accent = Color.rgb(109, 224, 203)
    private val primary = Color.rgb(234, 241, 247)
    private val muted = Color.rgb(148, 168, 185)
    private val warning = Color.rgb(245, 190, 95)
    private val danger = Color.rgb(255, 128, 125)

    private var selectedCode: String? = null
    private var selectedType: String? = null
    private var selectedName: String? = null
    private lateinit var fileStatus: TextView
    private lateinit var resultText: TextView
    private lateinit var consent: CheckBox
    private lateinit var analyzeButton: Button

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "ZEIYAN • Analisis Kode"

        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(22), dp(18), dp(28))
            setBackgroundColor(this@SourceCodeAnalyzerActivity.background)
        }
        page.addView(text("ANALISIS KODE STATIS", 22f, accent, true), match())
        page.addView(space(8))
        page.addView(
            text(
                "Pilih sendiri file teks kode untuk diperiksa oleh aturan statis di server. Kode tidak dijalankan dan tidak disimpan dalam riwayat server.",
                13f,
                primary
            ),
            match()
        )
        page.addView(space(10))

        val sessionCard = card()
        sessionCard.addView(text("STATUS SERVER", 11f, accent, true))
        sessionCard.addView(space(6))
        sessionCard.addView(
            text(
                if (BackendSession.hasSession(this)) {
                    "Perangkat terdaftar • " + BackendSession.baseUrl(this)
                } else {
                    "Belum ada sesi perangkat. Daftarkan perangkat terlebih dahulu."
                },
                12f,
                muted
            )
        )
        val settingsButton = button("PENGATURAN SERVER", surface, primary)
        settingsButton.setOnClickListener {
            startActivity(Intent(this, ServerSettingsActivity::class.java))
        }
        sessionCard.addView(settingsButton, matchTop(10))
        page.addView(sessionCard, match())

        val chooseButton = button("PILIH FILE KODE", accent, Color.rgb(7, 24, 28))
        chooseButton.setOnClickListener { chooseSource() }
        page.addView(chooseButton, matchTop(14))

        fileStatus = text(
            "Belum ada file dipilih. Format: .java, .kt, .js, .ts, .smali, atau .xml. Maksimum 48 KiB.",
            13f,
            primary
        )
        page.addView(card().apply {
            addView(fileStatus, match())
        }, matchTop(10))

        page.addView(space(12))
        consent = CheckBox(this).apply {
            text = "Saya setuju mengirim teks dari file yang saya pilih ke server ZEIYAN untuk analisis statis."
            setTextColor(primary)
            buttonTintList = android.content.res.ColorStateList.valueOf(accent)
            textSize = 13f
            setPadding(0, dp(4), 0, dp(4))
            setOnCheckedChangeListener { _, _ -> updateAnalyzeEnabled() }
        }
        page.addView(consent, match())

        page.addView(
            text(
                "Sebelum setuju: pastikan file tidak berisi password, API key, token, private key, atau data pribadi. Server memproses teks sementara dan tidak menyimpannya. Pengiriman hanya terjadi saat tombol analisis ditekan.",
                12f,
                warning
            ),
            matchTop(6)
        )

        analyzeButton = button("KIRIM & ANALISIS", surface, muted)
        analyzeButton.isEnabled = false
        analyzeButton.setOnClickListener { analyzeSelected() }
        page.addView(analyzeButton, matchTop(12))

        resultText = text(
            "Hasil analisis akan muncul di sini. Indikator API dapat memiliki penggunaan yang sah dan bukan bukti malware.",
            13f,
            primary
        )
        page.addView(card().apply {
            addView(text("HASIL ANALISIS", 11f, accent, true))
            addView(space(8))
            addView(resultText, match())
        }, matchTop(14))

        setContentView(ScrollView(this).apply { addView(page) })
        updateAnalyzeEnabled()
    }

    private fun chooseSource() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        startActivityForResult(intent, REQUEST_SOURCE)
    }

    @Deprecated("Platform document-picker callback retained for broad Android compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_SOURCE || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        fileStatus.text = "Membaca file pilihan..."
        selectedCode = null
        selectedType = null
        selectedName = null
        consent.isChecked = false
        updateAnalyzeEnabled()

        executor.execute {
            val result = runCatching { readSource(uri) }
            runOnUiThread {
                result.onSuccess { source ->
                    selectedCode = source.code
                    selectedType = source.type
                    selectedName = source.name
                    fileStatus.text = "FILE DIPILIH\n" + source.name +
                        "\nJenis: " + source.type +
                        "\nUkuran: " + source.bytes + " byte" +
                        "\n\nTeks belum dikirim. Centang persetujuan lalu tekan tombol analisis."
                }.onFailure {
                    fileStatus.text = "File tidak dapat digunakan: " + (it.message ?: "Format tidak didukung.")
                }
                updateAnalyzeEnabled()
            }
        }
    }

    private data class SelectedSource(
        val name: String,
        val type: String,
        val code: String,
        val bytes: Int
    )

    private fun readSource(uri: Uri): SelectedSource {
        val name = queryName(uri) ?: error("Nama file tidak tersedia.")
        val extension = name.substringAfterLast('.', "").lowercase()
        val type = when (extension) {
            "java" -> "java"
            "kt", "kts" -> "kotlin"
            "js", "jsx" -> "javascript"
            "ts", "tsx" -> "typescript"
            "smali" -> "smali"
            "xml" -> "manifest_xml"
            else -> error("Format tidak didukung. Pilih .java, .kt, .js, .ts, .smali, atau .xml.")
        }

        val output = ByteArrayOutputStream()
        val stream = contentResolver.openInputStream(uri) ?: error("Android tidak dapat membuka file.")
        stream.use { input ->
            val buffer = ByteArray(4096)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (output.size() + count > MAX_SOURCE_BYTES) {
                    error("Ukuran kode melebihi batas 48 KiB.")
                }
                output.write(buffer, 0, count)
            }
        }

        val bytes = output.toByteArray()
        require(bytes.none { it == 0.toByte() }) { "File terlihat seperti data biner, bukan teks kode." }
        val decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val code = decoder.decode(ByteBuffer.wrap(bytes)).toString()
        require(code.isNotBlank()) { "File kosong." }
        return SelectedSource(name, type, code, bytes.size)
    }

    private fun queryName(uri: Uri): String? {
        var cursor: Cursor? = null
        return try {
            cursor = contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            if (cursor != null && cursor.moveToFirst()) {
                cursor.getString(cursor.getColumnIndexOrThrow(OpenableColumns.DISPLAY_NAME))
            } else null
        } finally {
            cursor?.close()
        }
    }

    private fun analyzeSelected() {
        val code = selectedCode ?: return
        val type = selectedType ?: return
        if (!consent.isChecked) return
        if (!BackendSession.hasSession(this)) {
            resultText.text = "Daftarkan perangkat pada Pengaturan Server terlebih dahulu."
            return
        }

        analyzeButton.isEnabled = false
        resultText.text = "Mengirim teks yang dipilih dan menjalankan analisis statis..."
        executor.execute {
            val result = runCatching { ZeiyanBackendApi.analyzeSource(this, type, code) }
            runOnUiThread {
                if (result.isSuccess) {
                    resultText.text = formatResult(result.getOrThrow())
                    selectedCode = null
                    selectedType = null
                    selectedName = null
                    consent.isChecked = false
                    fileStatus.text = "Teks yang dipilih telah dilepas dari layar analisis. Pilih file lain untuk pemeriksaan berikutnya."
                } else {
                    resultText.text = result.exceptionOrNull()?.message ?: "Analisis gagal."
                }
                updateAnalyzeEnabled()
            }
        }
    }

    private fun formatResult(response: org.json.JSONObject): String {
        val analysis = response.optJSONObject("analysis") ?: return "Respons server tidak lengkap."
        val lines = mutableListOf<String>()
        lines += analysis.optString("summary", "Tidak ada ringkasan.")
        lines += ""
        lines += "Indikator: " + analysis.optInt("indicatorCount", 0)
        lines += "Ukuran sumber: " + analysis.optInt("sourceBytes", 0) + " byte"
        lines += "SHA-256: " + analysis.optString("sourceSha256", "-")
        lines += "Sumber disimpan server: " + if (analysis.optBoolean("sourceRetained")) "Ya" else "Tidak"
        val items = analysis.optJSONArray("indicators")
        if (items != null && items.length() > 0) {
            lines += ""
            for (index in 0 until items.length()) {
                val item = items.optJSONObject(index) ?: continue
                lines += "[" + item.optString("severity").uppercase() + "] " + item.optString("title")
                lines += "Kategori: " + item.optString("category")
                lines += "Jumlah kecocokan: " + item.optInt("matchCount")
                lines += item.optString("explanation")
                lines += "Saran: " + item.optString("recommendation")
                lines += ""
            }
        } else {
            lines += ""
            lines += "Tidak ada indikator yang cocok dengan aturan saat ini. Ini bukan jaminan kode aman."
        }
        lines += ""
        lines += "Catatan: analisis pola teks terbatas. Kode tidak dijalankan dan tidak didekompilasi."
        return lines.joinToString("\n")
    }

    private fun updateAnalyzeEnabled() {
        val enabled = selectedCode != null && consent.isChecked &&
            BackendSession.hasSession(this) && !executor.isShutdown
        analyzeButton.isEnabled = enabled
        analyzeButton.backgroundTintList = android.content.res.ColorStateList.valueOf(
            if (enabled) accent else surface
        )
        analyzeButton.setTextColor(if (enabled) Color.rgb(7, 24, 28) else muted)
    }

    private fun card() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(surface, 16)
        setPadding(dp(14), dp(14), dp(14), dp(14))
    }

    private fun button(value: String, fill: Int, textColor: Int) = Button(this).apply {
        text = value
        isAllCaps = false
        textSize = 13f
        setTextColor(textColor)
        backgroundTintList = android.content.res.ColorStateList.valueOf(fill)
        minHeight = dp(48)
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
    private fun rounded(color: Int, radius: Int) = GradientDrawable().apply {
        setColor(color)
        cornerRadius = dp(radius).toFloat()
    }

    override fun onDestroy() {
        selectedCode = null
        executor.shutdownNow()
        super.onDestroy()
    }

    companion object {
        private const val REQUEST_SOURCE = 4203
        private const val MAX_SOURCE_BYTES = 48 * 1024
    }
}
