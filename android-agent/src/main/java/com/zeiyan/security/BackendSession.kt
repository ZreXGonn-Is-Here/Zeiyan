package com.zeiyan.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URI
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Stores the device bearer token encrypted with an Android Keystore AES key. */
object BackendSession {
    private const val PREFS = "zeiyan_backend_session"
    private const val KEY_ALIAS = "zeiyan_device_token_aes_v1"
    private const val TOKEN_IV = "token_iv"
    private const val TOKEN_VALUE = "token_value"
    private const val BASE_URL = "base_url"
    private const val DEFAULT_BASE_URL = "https://zeiyan-api.zoldiakmolin.workers.dev"
    private const val LEGACY_DEFAULT_BASE_URL = "http://localhost:8787"

    fun save(context: Context, baseUrl: String, token: String) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val encrypted = cipher.doFinal(token.toByteArray(StandardCharsets.UTF_8))
        prefs(context).edit()
            .putString(BASE_URL, baseUrl)
            .putString(TOKEN_IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .putString(TOKEN_VALUE, Base64.encodeToString(encrypted, Base64.NO_WRAP))
            .apply()
    }

    fun token(context: Context): String? {
        val store = prefs(context)
        val ivText = store.getString(TOKEN_IV, null) ?: return null
        val valueText = store.getString(TOKEN_VALUE, null) ?: return null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val iv = Base64.decode(ivText, Base64.NO_WRAP)
            val encrypted = Base64.decode(valueText, Base64.NO_WRAP)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(encrypted), StandardCharsets.UTF_8)
        } catch (_: Exception) {
            clear(context)
            null
        }
    }

    /**
     * Uses the deployed HTTPS API by default. Migrate the old localhost default
     * once and discard its token because a guest token is scoped to its server.
     * Explicit non-default server URLs remain untouched.
     */
    fun baseUrl(context: Context): String {
        val store = prefs(context)
        val saved = store.getString(BASE_URL, null)
        return when {
            saved == null -> {
                store.edit().putString(BASE_URL, DEFAULT_BASE_URL).apply()
                DEFAULT_BASE_URL
            }
            saved.trimEnd('/') == LEGACY_DEFAULT_BASE_URL -> {
                store.edit()
                    .putString(BASE_URL, DEFAULT_BASE_URL)
                    .remove(TOKEN_IV)
                    .remove(TOKEN_VALUE)
                    .apply()
                DEFAULT_BASE_URL
            }
            else -> saved
        }
    }

    fun hasSession(context: Context): Boolean = token(context) != null

    fun setBaseUrl(context: Context, baseUrl: String) {
        prefs(context).edit().putString(BASE_URL, baseUrl).apply()
    }

    fun clear(context: Context) {
        prefs(context).edit().remove(TOKEN_IV).remove(TOKEN_VALUE).apply()
    }

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = keyStore.getKey(KEY_ALIAS, null)
        if (existing is SecretKey) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }
}

data class ZeiyanChatTurn(val role: String, val content: String)

object ZeiyanBackendApi {
    fun health(context: Context): JSONObject {
        val baseUrl = normalizeBaseUrl(BackendSession.baseUrl(context))
        return getJson(baseUrl, "/health")
    }

    /** Creates an anonymous, expiring server session only when an online feature is requested. */
    fun ensureGuestSession(context: Context) {
        val storedToken = BackendSession.token(context)
        if (storedToken != null) {
            val baseUrl = normalizeBaseUrl(BackendSession.baseUrl(context))
            try {
                getJson(baseUrl, "/v1/device/session", storedToken)
                return
            } catch (error: IllegalStateException) {
                val message = error.message.orEmpty()
                val invalid = message.contains("invalid_or_revoked_device_token") ||
                    message.contains("device_authentication_required")
                if (!invalid) throw error
                BackendSession.clear(context)
            }
        }
        ensureDeviceToken(context)
    }

    private fun ensureDeviceToken(context: Context): String {
        BackendSession.token(context)?.let { return it }
        val baseUrl = normalizeBaseUrl(BackendSession.baseUrl(context))
        val response = postJson(baseUrl, "/v1/guest", JSONObject(), null, readTimeoutMs = 15_000)
        val token = response.optString("accessToken")
        require(token.length >= 40) { "Server tidak memberikan sesi Guest yang valid." }
        BackendSession.save(context, baseUrl, token)
        return token
    }

    private fun authenticatedPost(
        context: Context,
        path: String,
        payload: JSONObject,
        readTimeoutMs: Int = 20_000
    ): JSONObject {
        val baseUrl = normalizeBaseUrl(BackendSession.baseUrl(context))
        val token = ensureDeviceToken(context)
        return try {
            postJson(baseUrl, path, payload, token, readTimeoutMs)
        } catch (error: IllegalStateException) {
            val message = error.message.orEmpty()
            val expired = message.contains("invalid_or_revoked_device_token") ||
                message.contains("device_authentication_required")
            if (!expired) throw error
            BackendSession.clear(context)
            val replacement = ensureDeviceToken(context)
            postJson(baseUrl, path, payload, replacement, readTimeoutMs)
        }
    }

    fun chat(context: Context, messages: List<ZeiyanChatTurn>, securityContext: String): JSONObject {
        require(messages.isNotEmpty() && messages.size <= 12) { "Riwayat chat tidak valid." }
        val history = org.json.JSONArray()
        messages.forEach { turn ->
            require(turn.role == "user" || turn.role == "assistant") { "Peran chat tidak valid." }
            require(turn.content.isNotBlank() && turn.content.length <= 2000) { "Pesan chat tidak valid." }
            history.put(
                JSONObject()
                    .put("role", turn.role)
                    .put("content", turn.content)
            )
        }
        val payload = JSONObject()
            .put("consent", true)
            .put("privacyNoticeVersion", "3")
            .put("messages", history)
        if (securityContext.isNotBlank()) {
            payload.put("context", securityContext.take(8000))
        }
        return try {
            authenticatedPost(context, "/v1/chat", payload, readTimeoutMs = 70_000)
        } catch (error: IllegalStateException) {
            val raw = error.message.orEmpty()
            val friendly = when {
                raw.contains("ai_provider_temporarily_unavailable") ->
                    "Penyedia AI sedang sibuk atau mengalami gangguan sementara. Coba lagi nanti."
                raw.contains("ai_provider_rate_limited") ->
                    "Batas permintaan AI tercapai. Tunggu sebentar sebelum mencoba lagi."
                raw.contains("ai_provider_timeout") ->
                    "Penyedia AI terlalu lama merespons. Coba lagi nanti."
                raw.contains("ai_provider_unreachable") ->
                    "Server tidak dapat menjangkau penyedia AI. Periksa koneksi server."
                raw.contains("ai_provider_auth_failed") ->
                    "Autentikasi penyedia AI gagal. Operator server perlu memeriksa konfigurasi."
                raw.contains("ai_provider_model_unavailable") ->
                    "Model AI yang dipilih tidak tersedia. Operator server perlu memeriksa nama model."
                raw.contains("ai_provider_content_blocked") ->
                    "Permintaan tidak dapat dijawab karena kebijakan keselamatan penyedia AI."
                raw.contains("chat_rate_limited") ->
                    "Terlalu banyak pesan dikirim dalam waktu singkat. Tunggu sebelum mencoba lagi."
                else -> raw.ifBlank { "AI online belum dapat digunakan." }
            }
            throw IllegalStateException(friendly, error)
        }
    }
    fun normalizeBaseUrl(raw: String): String {
        val candidate = raw.trim().trimEnd('/')
        require(candidate.isNotEmpty()) { "Masukkan alamat server." }
        val uri = URI(candidate)
        val scheme = uri.scheme?.lowercase()
        val host = uri.host?.lowercase()
        require(host != null && uri.userInfo == null && uri.query == null && uri.fragment == null) {
            "Alamat server tidak valid."
        }
        require(uri.path.isNullOrEmpty() || uri.path == "/") { "Alamat server cukup berisi domain dan port." }
        val localHost = host == "localhost" || host == "127.0.0.1"
        require(scheme == "https" || (scheme == "http" && localHost)) {
            "Server jarak jauh wajib memakai HTTPS. HTTP hanya diizinkan untuk localhost."
        }
        return "$scheme://${uri.rawAuthority}"
    }

    fun enroll(context: Context, rawBaseUrl: String, code: String, deviceLabel: String): String {
        val baseUrl = normalizeBaseUrl(rawBaseUrl)
        val payload = JSONObject()
            .put("enrollmentCode", code.trim())
            .put("deviceLabel", deviceLabel.trim())
        val response = postJson(baseUrl, "/v1/enroll", payload, null)
        val token = response.optString("accessToken")
        require(token.length >= 40) { "Server tidak memberikan token perangkat yang valid." }
        BackendSession.save(context, baseUrl, token)
        return response.optJSONObject("device")?.optString("label") ?: deviceLabel
    }

    fun analyzeSource(context: Context, sourceType: String, sourceCode: String): JSONObject {
        val payload = JSONObject()
            .put("consent", true)
            .put("privacyNoticeVersion", "1")
            .put("sourceType", sourceType)
            .put("sourceCode", sourceCode)
        return authenticatedPost(context, "/v1/analyze-code", payload)
    }

    fun submitScanReport(context: Context, report: ScanReport): JSONObject {
        val deviceFacts = JSONObject()
            .put("androidVersion", report.androidVersion)
            .put("apiLevel", report.apiLevel)
        if (report.securityPatch.matches(Regex("^\\d{4}-\\d{2}-\\d{2}$"))) {
            deviceFacts.put("securityPatch", report.securityPatch)
        }
        report.secureLockEnabled?.let { deviceFacts.put("secureLockEnabled", it) }
        report.developerOptionsEnabled?.let { deviceFacts.put("developerOptionsEnabled", it) }
        report.adbEnabled?.let { deviceFacts.put("adbEnabled", it) }

        val findings = org.json.JSONArray()
        for (finding in report.findings) {
            val category = when (finding.id) {
                "system.patch.age", "system.patch.unknown" -> "patch"
                "device.lock.enabled", "device.lock.missing" -> "screen_lock"
                "device.developer_options" -> "developer_options"
                "device.adb_enabled" -> "adb"
                else -> "other"
            }
            val summary = (finding.explanation + " Bukti: " + finding.evidence).take(600)
            findings.put(
                JSONObject()
                    .put("id", finding.id)
                    .put("category", category)
                    .put("severity", finding.severity.label.lowercase(java.util.Locale.ROOT))
                    .put("title", finding.title.take(100))
                    .put("summary", summary)
                    .put("confidence", if (category == "other") "medium" else "high")
                    .put("source", "local_check")
            )
        }

        val scan = JSONObject()
            .put("schemaVersion", 1)
            .put("scannedAt", report.scannedAtIso)
            .put("platform", "android")
            .put("deviceFacts", deviceFacts)
            .put("findings", findings)

        val payload = JSONObject()
            .put("consent", true)
            .put("privacyNoticeVersion", "1")
            .put("scan", scan)

        val analysisResponse = authenticatedPost(context, "/v1/analyze", payload)
        val analystResponse = authenticatedPost(context, "/v1/analyst/plan", payload)
        val storedResponse = authenticatedPost(context, "/v1/reports", payload)
        return JSONObject()
            .put("analysis", analysisResponse.optJSONObject("analysis") ?: JSONObject())
            .put("analystPlan", analystResponse.optJSONObject("plan") ?: JSONObject())
            .put("storedReport", storedResponse)
    }

    fun revoke(context: Context) {
        val token = BackendSession.token(context) ?: error("Tidak ada sesi perangkat.")
        val baseUrl = normalizeBaseUrl(BackendSession.baseUrl(context))
        postJson(baseUrl, "/v1/device/revoke", JSONObject(), token)
        BackendSession.clear(context)
    }

    private fun openApiConnection(baseUrl: String, path: String): HttpURLConnection {
        val url = URL(baseUrl + path)
        val host = url.host.lowercase(java.util.Locale.ROOT)
        val localHost = host == "localhost" || host == "127.0.0.1"
        val rawConnection = if (localHost) {
            url.openConnection(Proxy.NO_PROXY)
        } else {
            url.openConnection()
        }
        return rawConnection as HttpURLConnection
    }

    private fun getJson(baseUrl: String, path: String, token: String? = null): JSONObject {
        val connection = openApiConnection(baseUrl, path).apply {
            requestMethod = "GET"
            connectTimeout = 8_000
            readTimeout = 8_000
            useCaches = false
            setRequestProperty("Accept", "application/json")
            // Avoid stale pooled loopback sockets after the Termux server restarts.
            setRequestProperty("Connection", "close")
            instanceFollowRedirects = false
            if (token != null) setRequestProperty("Authorization", "Bearer $token")
        }
        try {
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val responseText = stream?.use { input ->
                val buffer = ByteArrayOutputStream()
                val chunk = ByteArray(2048)
                while (true) {
                    val count = input.read(chunk)
                    if (count < 0) break
                    if (buffer.size() + count > 64 * 1024) error("Respons status server terlalu besar.")
                    buffer.write(chunk, 0, count)
                }
                buffer.toString("UTF-8")
            }.orEmpty()
            val json = runCatching { JSONObject(responseText) }.getOrElse { JSONObject() }
            if (status !in 200..299) {
                val errorCode = json.optString("error", "server_request_failed")
                throw IllegalStateException("Server menolak permintaan: $errorCode (HTTP $status).")
            }
            return json
        } finally {
            connection.disconnect()
        }
    }

    private fun postJson(
        baseUrl: String,
        path: String,
        payload: JSONObject,
        token: String?,
        readTimeoutMs: Int = 20_000
    ): JSONObject {
        val requestBytes = payload.toString().toByteArray(StandardCharsets.UTF_8)
        val connection = openApiConnection(baseUrl, path).apply {
            requestMethod = "POST"
            connectTimeout = 10_000
            setFixedLengthStreamingMode(requestBytes.size)
            readTimeout = readTimeoutMs.coerceIn(5_000, 75_000)
            doOutput = true
            useCaches = false
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            // Use a fresh socket for each request; do not reuse a closed keep-alive socket.
            setRequestProperty("Connection", "close")
            instanceFollowRedirects = false
            if (token != null) setRequestProperty("Authorization", "Bearer $token")
        }

        try {
            connection.outputStream.use { output ->
                output.write(requestBytes)
                output.flush()
            }
            val status = connection.responseCode
            val input = if (status in 200..299) connection.inputStream else connection.errorStream
            val responseText = input?.use { stream ->
                val buffer = ByteArrayOutputStream()
                val chunk = ByteArray(4096)
                while (true) {
                    val count = stream.read(chunk)
                    if (count < 0) break
                    if (buffer.size() + count > 512 * 1024) error("Respons server terlalu besar.")
                    buffer.write(chunk, 0, count)
                }
                buffer.toString("UTF-8")
            }.orEmpty()
            val json = runCatching { JSONObject(responseText) }.getOrElse { JSONObject() }
            if (status !in 200..299) {
                val errorCode = json.optString("error", "server_request_failed")
                throw IllegalStateException("Server menolak permintaan: $errorCode (HTTP $status).")
            }
            return json
        } finally {
            connection.disconnect()
        }
    }
}
