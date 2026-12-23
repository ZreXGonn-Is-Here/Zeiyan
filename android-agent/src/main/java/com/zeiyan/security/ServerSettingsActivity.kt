package com.zeiyan.security

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.text.InputType
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.Executors

class ServerSettingsActivity : Activity() {
    private val executor = Executors.newSingleThreadExecutor()
    private val background = Color.rgb(10, 17, 26)
    private val surface = Color.rgb(18, 30, 42)
    private val accent = Color.rgb(109, 224, 203)
    private val primary = Color.rgb(234, 241, 247)
    private val muted = Color.rgb(148, 168, 185)
    private val warning = Color.rgb(245, 190, 95)

    private lateinit var serverInput: EditText
    private lateinit var codeInput: EditText
    private lateinit var labelInput: EditText
    private lateinit var statusText: TextView
    private lateinit var enrollButton: Button
    private lateinit var revokeButton: Button

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "ZEIYAN • Server"
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(22), dp(18), dp(28))
            setBackgroundColor(this@ServerSettingsActivity.background)
        }

        page.addView(text("KONEKSI SERVER", 23f, accent, true), match())
        page.addView(space(8))
        page.addView(
            text(
                "Hubungkan perangkat ke server ZEIYAN. Untuk pengujian satu HP, jalankan server di Termux pada perangkat yang sama.",
                13f,
                primary
            ),
            match()
        )
        page.addView(space(10))
        page.addView(text("SERVER URL", 11f, muted, true), match())
        serverInput = field("http://localhost:8787", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        serverInput.setText(BackendSession.baseUrl(this))
        page.addView(serverInput, matchTop(6))
        page.addView(space(6))
        page.addView(
            text(
                "HTTP hanya diizinkan untuk localhost. Server di internet wajib memakai HTTPS.",
                12f,
                warning
            ),
            match()
        )

        page.addView(space(18))
        page.addView(text("NAMA PERANGKAT", 11f, muted, true), match())
        labelInput = field("ZEIYAN Android", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES)
        labelInput.setText("ZEIYAN Android")
        page.addView(labelInput, matchTop(6))

        page.addView(space(18))
        page.addView(text("KODE PENDAFTARAN SEKALI PAKAI", 11f, muted, true), match())
        codeInput = field("Masukkan kode dari admin server", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
        page.addView(codeInput, matchTop(6))

        page.addView(space(8))
        page.addView(
            text(
                "Kode dibuat di sisi server dengan perintah admin. Setelah berhasil, kode langsung ditandai terpakai. Token perangkat disimpan terenkripsi memakai Android Keystore dan tidak ditampilkan lagi.",
                12f,
                muted
            ),
            match()
        )

        enrollButton = button("DAFTARKAN PERANGKAT", accent, Color.rgb(7, 24, 28))
        enrollButton.setOnClickListener { enroll() }
        page.addView(enrollButton, matchTop(16))

        statusText = text("", 13f, primary)
        val statusCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(surface, 16)
            setPadding(dp(14), dp(14), dp(14), dp(14))
            addView(statusText, match())
        }
        page.addView(statusCard, matchTop(14))

        revokeButton = button("CABUT AKSES PERANGKAT", surface, primary)
        revokeButton.setOnClickListener { revoke() }
        page.addView(revokeButton, matchTop(10))

        page.addView(space(18))
        page.addView(
            text(
                "Keamanan: jangan bagikan kode pendaftaran atau token perangkat. Jangan gunakan server HTTP publik. Prototipe backend menyimpan laporan pada file lokal dan belum layak dibuka ke internet.",
                12f,
                warning
            ),
            match()
        )

        setContentView(ScrollView(this).apply { addView(page) })
        renderStatus()
    }

    private fun enroll() {
        if (enrollButton.isEnabled.not()) return
        val baseUrl = serverInput.text?.toString().orEmpty()
        val code = codeInput.text?.toString().orEmpty()
        val label = labelInput.text?.toString().orEmpty()
        if (code.isBlank()) {
            statusText.text = "Masukkan kode pendaftaran dari admin server."
            return
        }
        if (label.trim().length !in 2..50) {
            statusText.text = "Nama perangkat harus terdiri dari 2 sampai 50 karakter."
            return
        }

        enrollButton.isEnabled = false
        statusText.text = "Menghubungkan dan mendaftarkan perangkat..."
        executor.execute {
            val result = runCatching { ZeiyanBackendApi.enroll(this, baseUrl, code, label) }
            runOnUiThread {
                enrollButton.isEnabled = true
                if (result.isSuccess) {
                    codeInput.text?.clear()
                    statusText.text = "TERHUBUNG\nPerangkat terdaftar sebagai: " + result.getOrThrow() +
                        "\nToken tersimpan dalam Android Keystore. Kode pendaftaran sudah digunakan."
                } else {
                    statusText.text = result.exceptionOrNull()?.message ?: "Pendaftaran gagal."
                }
                renderStatus()
            }
        }
    }

    private fun revoke() {
        if (!BackendSession.hasSession(this)) {
            statusText.text = "Belum ada perangkat yang terdaftar."
            renderStatus()
            return
        }
        revokeButton.isEnabled = false
        statusText.text = "Mencabut akses perangkat..."
        executor.execute {
            val result = runCatching { ZeiyanBackendApi.revoke(this) }
            runOnUiThread {
                revokeButton.isEnabled = true
                statusText.text = if (result.isSuccess) {
                    "Akses perangkat berhasil dicabut dari server. Token lokal juga dihapus."
                } else {
                    result.exceptionOrNull()?.message ?: "Pencabutan gagal. Token lokal tetap disimpan."
                }
                renderStatus()
            }
        }
    }

    private fun renderStatus() {
        val connected = BackendSession.hasSession(this)
        revokeButton.isEnabled = connected
        if (connected && statusText.text.isNullOrBlank()) {
            statusText.text = "TERDAFTAR\nServer: " + BackendSession.baseUrl(this) +
                "\nToken terenkripsi tersimpan pada Android Keystore."
        } else if (!connected && statusText.text.isNullOrBlank()) {
            statusText.text = "BELUM TERDAFTAR\nTidak ada token perangkat yang tersimpan."
        }
    }

    private fun field(hintText: String, type: Int) = EditText(this).apply {
        hint = hintText
        inputType = type
        setHintTextColor(muted)
        setTextColor(primary)
        textSize = 14f
        setPadding(dp(12), dp(10), dp(12), dp(10))
        background = rounded(surface, 12)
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
        executor.shutdownNow()
        super.onDestroy()
    }
}
