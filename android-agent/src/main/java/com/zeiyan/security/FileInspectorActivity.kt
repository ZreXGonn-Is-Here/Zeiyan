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
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.security.MessageDigest

/** User-initiated local file metadata and SHA-256 inspection. */
class FileInspectorActivity : Activity() {
    private val bg = Color.rgb(10, 17, 26)
    private val cardColor = Color.rgb(18, 30, 42)
    private val accent = Color.rgb(109, 224, 203)
    private val mainText = Color.rgb(234, 241, 247)
    private val muted = Color.rgb(148, 168, 185)
    private lateinit var resultText: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "ZEIYAN • Pemeriksaan File"
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(22), dp(18), dp(28))
            setBackgroundColor(bg)
        }
        page.addView(text("PEMERIKSAAN FILE", 22f, accent, true), match())
        page.addView(space(8))
        page.addView(text("Pilih file sendiri melalui pemilih dokumen Android. ZEIYAN akan membaca metadata dan menghitung SHA-256 secara lokal.", 14f, mainText), match())
        page.addView(space(12))
        page.addView(text("Batas ukuran: 100 MiB. File tidak dijalankan, diubah, atau dikirim ke server. Hash saja belum dapat menentukan apakah file berbahaya.", 12f, muted), match())
        val choose = Button(this).apply {
            text = "PILIH FILE"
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
        resultText.text = "Memeriksa file yang dipilih..."
        Thread {
            val result = runCatching { inspect(uri) }
            runOnUiThread {
                resultText.text = result.getOrElse {
                    "Pemeriksaan tidak selesai. ${it.message ?: "File tidak dapat dibaca."}"
                }
            }
        }.start()
    }

    private fun inspect(uri: Uri): String {
        val name = queryName(uri) ?: "Nama file tidak tersedia"
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        val maxBytes = 100L * 1024L * 1024L
        val stream = contentResolver.openInputStream(uri) ?: error("Android tidak dapat membuka file ini.")
        stream.use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                total += count
                require(total <= maxBytes) { "Ukuran file melebihi batas 100 MiB. Tidak ada hasil hash yang dibuat." }
                digest.update(buffer, 0, count)
            }
        }
        val hash = digest.digest().joinToString("") { "%02x".format(it) }
        return "FILE DIPERIKSA\n\nNama: $name\nUkuran dibaca: $total byte\nSHA-256:\n$hash\n\nINTERPRETASI\nHash adalah sidik jari digital file. Hash ini belum dibandingkan dengan database ancaman, jadi ZEIYAN belum dapat memberi verdict aman/berbahaya. Jangan menginstal atau membuka file yang sumbernya tidak kamu percaya."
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

    companion object { private const val REQUEST_FILE = 4102 }
}
