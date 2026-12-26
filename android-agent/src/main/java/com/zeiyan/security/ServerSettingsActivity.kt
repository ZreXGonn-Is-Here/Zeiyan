package com.zeiyan.security

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.text.InputType
import android.view.View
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
    private lateinit var statusText: TextView
    private lateinit var connectButton: Button
    private lateinit var revokeButton: Button
    private lateinit var advancedPanel: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "ZEIYAN • Koneksi Online"

        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(22), dp(18), dp(28))
            setBackgroundColor(this@ServerSettingsActivity.background)
        }

        page.addView(text("KONEKSI ONLINE", 23f, accent, true), match())
        page.addView(space(8))
        page.addView(
            text(
                "Tidak perlu kode pendaftaran atau akun untuk mulai. Saat fitur online digunakan, ZEIYAN membuat sesi Guest sementara secara otomatis. Pemindaian lokal tetap bisa dipakai tanpa server.",
                13f,
                primary
            ),
            match()
        )

        page.addView(space(16))
        val statusCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(surface, 16)
            setPadding(dp(14), dp(14), dp(14), dp(14))
            addView(text("STATUS AKSES", 11f, accent, true), match())
            addView(space(8))
            statusText = text("", 13f, primary)
            addView(statusText, match())
        }
        page.addView(statusCard, match())

        connectButton = button("COBA HUBUNGKAN LAYANAN ONLINE", accent, Color.rgb(7, 24, 28))
        connectButton.setOnClickListener { connect() }
        page.addView(connectButton, matchTop(12))

        revokeButton = button("CABUT AKSES ONLINE", surface, primary)
        revokeButton.setOnClickListener { revoke() }
        page.addView(revokeButton, matchTop(8))

        val advancedToggle = button("PENGATURAN LANJUTAN", surface, primary)
        advancedToggle.setOnClickListener {
            advancedPanel.visibility = if (advancedPanel.visibility == View.VISIBLE) View.GONE else View.VISIBLE
        }
        page.addView(advancedToggle, matchTop(18))

        advancedPanel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            background = rounded(surface, 14)
            setPadding(dp(12), dp(12), dp(12), dp(12))
        }
        advancedPanel.addView(text("ALAMAT SERVER", 11f, muted, true), match())
        serverInput = field("https://zeiyan-api.zoldiakmolin.workers.dev", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        serverInput.setText(BackendSession.baseUrl(this))
        advancedPanel.addView(serverInput, matchTop(6))
        advancedPanel.addView(
            text(
                "Alamat bawaan memakai Cloudflare Worker resmi ZEIYAN. Jika memakai server Termux di perangkat yang sama, isi http://localhost:8787 secara manual. Server jarak jauh wajib memakai HTTPS. Mengganti alamat server akan menghapus sesi lokal saat ini.",
                12f,
                warning
            ),
            matchTop(6)
        )
        val saveAddress = button("SIMPAN ALAMAT SERVER", surface, primary)
        saveAddress.setOnClickListener {
            val result = runCatching { ZeiyanBackendApi.normalizeBaseUrl(serverInput.text?.toString().orEmpty()) }
            if (result.isFailure) {
                statusText.text = result.exceptionOrNull()?.message ?: "Alamat server tidak valid."
            } else {
                BackendSession.setBaseUrl(this, result.getOrThrow())
                BackendSession.clear(this)
                statusText.text = "Alamat server disimpan. Hubungkan kembali untuk membuat sesi Guest baru."
                renderStatus()
            }
        }
        advancedPanel.addView(saveAddress, matchTop(8))
        page.addView(advancedPanel, matchTop(8))

        page.addView(space(16))
        page.addView(
            text(
                "Privasi: sesi Guest hanya menyimpan ID acak, hash token, dan waktu kedaluwarsa. Token asli disimpan di Android Keystore. Sesi berlaku 30 hari dan dapat dicabut. Chat, laporan, serta kode pilihan hanya dikirim ketika pengguna menyetujui fitur terkait.",
                12f,
                muted
            ),
            match()
        )
        page.addView(space(8))
        page.addView(
            text(
                "Jika server sedang tidak aktif atau tidak terjangkau, ZEIYAN tetap dapat menjalankan pemeriksaan lokal dan asisten lokal.",
                12f,
                warning
            ),
            match()
        )

        setContentView(ScrollView(this).apply { addView(page) })
        renderStatus()
    }

    private fun connect() {
        if (!connectButton.isEnabled) return
        connectButton.isEnabled = false
        statusText.text = "MENGHUBUNGKAN • MEMERIKSA SERVER..."
        executor.execute {
            val result = runCatching {
                runOnUiThread { statusText.text = "MEMERIKSA JALUR HTTP KE SERVER..." }
                val health = try {
                    ZeiyanBackendApi.health(this)
                } catch (error: Exception) {
                    throw IllegalStateException(
                        "GAGAL MENJANGKAU ENDPOINT /health: " + connectionFailure(error),
                        error
                    )
                }
                runOnUiThread { statusText.text = "SERVER TERJANGKAU • MEMVALIDASI SESI GUEST..." }
                try {
                    ZeiyanBackendApi.ensureGuestSession(this)
                } catch (error: Exception) {
                    throw IllegalStateException(
                        "SERVER TERJANGKAU, TETAPI VALIDASI/PEMBUATAN SESI GUEST GAGAL: " +
                            connectionFailure(error),
                        error
                    )
                }
                health
            }
            runOnUiThread {
                connectButton.isEnabled = true
                val health = result.getOrNull()
                statusText.text = when {
                    result.isFailure ->
                        "BELUM TERHUBUNG • " + (result.exceptionOrNull()?.message ?: "Server tidak dapat dijangkau.") +
                            "\nPemindaian lokal tetap tersedia."
                    health?.optBoolean("aiEnabled", false) == true ->
                        "TERHUBUNG • SESI GUEST AKTIF\nAI online terkonfigurasi di server. Persetujuan tetap diminta saat chat dikirim."
                    else ->
                        "TERHUBUNG • SESI GUEST AKTIF\nProvider AI online belum dikonfigurasi. Pemindaian dan asisten lokal tetap tersedia."
                }
                renderStatus()
            }
        }
    }

    private fun connectionFailure(error: Throwable): String {
        val root = generateSequence(error) { it.cause }.last()
        val detail = when (root) {
            is java.net.SocketTimeoutException -> "waktu koneksi habis"
            is java.net.ConnectException -> "koneksi ditolak; pastikan server aktif"
            is java.net.UnknownHostException -> "alamat server tidak ditemukan"
            is SecurityException -> "akses jaringan ditolak Android"
            else -> root.message?.takeIf { it.isNotBlank() } ?: "kesalahan jaringan tidak dikenal"
        }
        return "$detail (${root.javaClass.simpleName})"
    }

    private fun revoke() {
        if (!BackendSession.hasSession(this)) {
            statusText.text = "Tidak ada sesi online tersimpan."
            renderStatus()
            return
        }
        revokeButton.isEnabled = false
        statusText.text = "MENCABUT AKSES ONLINE..."
        executor.execute {
            val result = runCatching { ZeiyanBackendApi.revoke(this) }
            if (result.isFailure) BackendSession.clear(this)
            runOnUiThread {
                revokeButton.isEnabled = true
                statusText.text = if (result.isSuccess) {
                    "AKSES DICABUT • Token dihapus dari perangkat dan sesi server dinonaktifkan."
                } else {
                    "Token lokal dihapus, tetapi server belum mengonfirmasi pencabutan. Sesi server yang tersisa akan kedaluwarsa otomatis."
                }
                renderStatus()
            }
        }
    }

    private fun renderStatus() {
        revokeButton.isEnabled = BackendSession.hasSession(this)
        if (!::statusText.isInitialized || !statusText.text.isNullOrBlank()) return
        statusText.text = if (BackendSession.hasSession(this)) {
            "SESI GUEST TERSIMPAN • BERLAKU HINGGA KEDALUWARSA\nServer: " + BackendSession.baseUrl(this) +
                "\nAkses tersimpan di perangkat. ZEIYAN akan memvalidasi sesi otomatis saat fitur online digunakan. Tombol di bawah hanya untuk tes koneksi."
        } else {
            "BELUM ADA SESI TERSIMPAN\nTidak perlu mendaftar. ZEIYAN akan membuat sesi Guest otomatis saat fitur online digunakan."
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
