package com.zeiyan.security

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.os.Build
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.Settings
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.io.FileInputStream
import java.nio.file.Files
import java.security.MessageDigest
import java.util.ArrayDeque
import java.util.concurrent.Executors

/**
 * Explains Android access boundaries and manages user-selected folder access.
 *
 * The app deliberately uses the Storage Access Framework instead of
 * MANAGE_EXTERNAL_STORAGE. Only the folder explicitly selected by the user
 * receives a persisted read grant.
 */
class PermissionCenterActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val prefs by lazy { getSharedPreferences(PREFS, MODE_PRIVATE) }
    private val bg = Color.rgb(10, 17, 26)
    private val cardColor = Color.rgb(18, 30, 42)
    private val accent = Color.rgb(109, 224, 203)
    private val mainText = Color.rgb(234, 241, 247)
    private val muted = Color.rgb(148, 168, 185)
    private val warning = Color.rgb(245, 190, 95)

    private lateinit var folderStatus: TextView
    private lateinit var scanButton: Button
    private lateinit var revokeButton: Button
    private lateinit var resultText: TextView
    private lateinit var allFilesStatus: TextView
    private lateinit var allFilesScanButton: Button
    private var selectedTreeUri: Uri? = null
    private var scanning = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "ZEIYAN • Pusat Perizinan"
        window.statusBarColor = bg
        window.navigationBarColor = bg
        render()
        updateFolderState()
        updateAllFilesAccessState()
    }

    override fun onResume() {
        super.onResume()
        if (::folderStatus.isInitialized) updateFolderState()
        if (::allFilesStatus.isInitialized) updateAllFilesAccessState()
    }

    private fun render() {
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(22), dp(18), dp(28))
            setBackgroundColor(bg)
        }
        page.addView(text("PUSAT PERIZINAN & AKSES", 22f, accent, true), match())
        page.addView(space(7))
        page.addView(text(
            "Atur akses sesuai fitur yang benar-benar digunakan. ZEIYAN tidak meminta semua izin sekaligus dan tidak mengaktifkan izin tanpa tindakanmu.",
            14f, mainText
        ), match())
        page.addView(space(14))

        val inventoryCard = card()
        inventoryCard.addView(text("1 • INVENTARIS APLIKASI", 13f, accent, true), match())
        inventoryCard.addView(space(6))
        val packageCount = visiblePackageCount()
        inventoryCard.addView(text(
            if (packageCount >= 0) {
                "Package visibility tersedia. Android saat ini menampilkan $packageCount paket untuk pemeriksaan metadata lokal."
            } else {
                "ZEIYAN belum dapat membaca inventaris paket melalui PackageManager."
            },
            13f, mainText
        ), match())
        inventoryCard.addView(space(6))
        inventoryCard.addView(text(
            "QUERY_ALL_PACKAGES sudah dideklarasikan di manifest. Ini bukan izin runtime yang bisa dinyalakan dari halaman Pengaturan. Distribusi melalui Google Play tetap harus memenuhi kebijakan visibilitas paket.",
            11f, muted
        ), match())
        page.addView(inventoryCard, matchTop(10))

        val folderCard = card()
        folderCard.addView(text("2 • PEMINDAIAN FOLDER PILIHAN", 13f, accent, true), match())
        folderCard.addView(space(6))
        folderCard.addView(text(
            "Pilih folder bersama seperti Download atau dokumen. Android akan meminta persetujuan melalui pemilih folder sistem. Akses baca dapat disimpan agar kamu tidak perlu memilih folder setiap kali.",
            13f, mainText
        ), match())
        folderCard.addView(space(8))
        folderStatus = text("Belum ada folder yang dipilih.", 12f, warning)
        folderCard.addView(folderStatus, match())
        val chooseButton = actionButton("PILIH FOLDER UNTUK DIPERIKSA", true)
        chooseButton.setOnClickListener { chooseFolder() }
        folderCard.addView(chooseButton, matchTop(10))

        scanButton = actionButton("PINDAI FOLDER TERPILIH", false)
        scanButton.isEnabled = false
        scanButton.setOnClickListener { startFolderScan() }
        folderCard.addView(scanButton, matchTop(7))

        revokeButton = actionButton("CABUT AKSES FOLDER", false)
        revokeButton.isEnabled = false
        revokeButton.setOnClickListener { revokeFolderAccess() }
        folderCard.addView(revokeButton, matchTop(7))

        resultText = text(
            "Pemindaian folder bersifat lokal. ZEIYAN menghitung SHA-256 dan mengelompokkan tipe file untuk ditinjau; hash belum dibandingkan dengan database ancaman.",
            12f, muted
        )
        folderCard.addView(space(9))
        folderCard.addView(resultText, match())
        page.addView(folderCard, matchTop(10))

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val broadStorageCard = card()
            broadStorageCard.addView(text("3 • PEMINDAIAN PENYIMPANAN BERSAMA", 13f, accent, true), match())
            broadStorageCard.addView(space(6))
            broadStorageCard.addView(text(
                "Mode lebih luas ini bersifat opsional. Untuk memakainya, Android meminta kamu mengaktifkan All files access dari Pengaturan khusus aplikasi. Izin ini sensitif; aktifkan hanya bila kamu memahami cakupannya.",
                12f, mainText
            ), match())
            broadStorageCard.addView(space(7))
            allFilesStatus = text("Memeriksa status akses...", 12f, warning)
            broadStorageCard.addView(allFilesStatus, match())
            val settingsButton = actionButton("BUKA PENGATURAN ALL FILES ACCESS", false)
            settingsButton.setOnClickListener { openAllFilesAccessSettings() }
            broadStorageCard.addView(settingsButton, matchTop(9))

            allFilesScanButton = actionButton("PINDAI PENYIMPANAN BERSAMA", false)
            allFilesScanButton.isEnabled = false
            allFilesScanButton.setOnClickListener { startSharedStorageScan() }
            broadStorageCard.addView(allFilesScanButton, matchTop(7))
            page.addView(broadStorageCard, matchTop(10))
        }

        val limitsCard = card()
        limitsCard.addView(text("3 • IZIN KHUSUS LAINNYA", 13f, accent, true), match())
        limitsCard.addView(space(6))
        limitsCard.addView(text(
            "Usage Access, Accessibility, VPN, lokasi, kamera, mikrofon, dan kontak tidak diminta. Versi ini belum memiliki pemeriksaan yang membutuhkan akses tersebut, jadi mengaktifkannya tidak akan memperluas hasil scan saat ini.",
            12f, muted
        ), match())
        limitsCard.addView(space(8))
        limitsCard.addView(text(
            "All files access tidak wajib. Pilihan folder melalui Storage Access Framework tetap menjadi opsi yang lebih terbatas. Mode penyimpanan bersama hanya membaca file yang dapat dijangkau Android; area privat aplikasi lain dan bagian sistem tetap tidak terbuka.",
            12f, mainText
        ), match())
        val appSettings = actionButton("BUKA INFO & IZIN APLIKASI", false)
        appSettings.setOnClickListener {
            startActivity(Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.parse("package:$packageName")
            ))
        }
        limitsCard.addView(appSettings, matchTop(10))
        page.addView(limitsCard, matchTop(10))

        val disclaimer = card()
        disclaimer.addView(text("BATAS PEMERIKSAAN", 12f, accent, true), match())
        disclaimer.addView(space(5))
        disclaimer.addView(text(
            "Pemindaian folder dibatasi maksimal $MAX_ITEMS item, ${MAX_FILE_BYTES / (1024L * 1024L)} MiB per file, dan ${MAX_TOTAL_BYTES / (1024L * 1024L)} MiB total data yang di-hash. File yang lebih besar atau tidak dapat dibaca akan dilewati. Folder privat aplikasi lain, partisi sistem, proses aktif, dan seluruh lalu lintas jaringan tetap berada di luar jangkauan aplikasi biasa.",
            11f, muted
        ), match())
        page.addView(disclaimer, matchTop(10))

        val scroll = ScrollView(this).apply { addView(page) }
        setContentView(scroll)
    }

    private fun updateFolderState() {
        val saved = prefs.getString(KEY_TREE_URI, null)?.let(Uri::parse)
        val hasGrant = saved != null && contentResolver.persistedUriPermissions.any {
            it.uri == saved && it.isReadPermission
        }
        selectedTreeUri = if (hasGrant) saved else null
        if (!hasGrant && saved != null) prefs.edit().remove(KEY_TREE_URI).apply()

        folderStatus.text = if (hasGrant) {
            "AKSES BACA TERSIMPAN • Folder pilihan siap diperiksa."
        } else {
            "BELUM ADA AKSES • Pilih folder untuk memberi cakupan baca terbatas."
        }
        scanButton.isEnabled = hasGrant && !scanning
        revokeButton.isEnabled = hasGrant && !scanning
        if (::allFilesScanButton.isInitialized) allFilesScanButton.isEnabled = hasAllFilesAccess() && !scanning
        if (scanning) scanButton.isEnabled = false
    }

    private fun chooseFolder() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
            addFlags(Intent.FLAG_GRANT_PREFIX_URI_PERMISSION)
        }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQUEST_TREE)
    }

    @Deprecated("Platform picker callback retained for broad Android compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_TREE || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        val readGranted = (data.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION) != 0
        if (!readGranted) {
            folderStatus.text = "Folder tidak dipilih: Android tidak memberikan akses baca."
            return
        }
        runCatching {
            contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }.onFailure {
            folderStatus.text = "Izin folder tidak dapat disimpan. Pilih folder lain atau periksa penyedia dokumen Android."
            return
        }
        val old = selectedTreeUri
        if (old != null && old != uri) {
            runCatching {
                contentResolver.releasePersistableUriPermission(old, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
        }
        prefs.edit().putString(KEY_TREE_URI, uri.toString()).apply()
        selectedTreeUri = uri
        resultText.text = "Folder tersimpan. Tekan PINDAI FOLDER TERPILIH untuk memulai pemeriksaan lokal."
        updateFolderState()
    }

    private fun revokeFolderAccess() {
        val uri = selectedTreeUri ?: return
        runCatching {
            contentResolver.releasePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        prefs.edit().remove(KEY_TREE_URI).apply()
        selectedTreeUri = null
        resultText.text = "Akses folder telah dicabut dari ZEIYAN."
        updateFolderState()
    }

    private fun startFolderScan() {
        val uri = selectedTreeUri ?: return
        if (scanning) return
        scanning = true
        scanButton.text = "MEMINDAI FOLDER..."
        scanButton.isEnabled = false
        if (::allFilesScanButton.isInitialized) allFilesScanButton.isEnabled = false
        resultText.text = "Memeriksa daftar file dan menghitung hash lokal..."
        worker.execute {
            val result = runCatching { scanTree(uri) }
            runOnUiThread {
                scanning = false
                scanButton.text = "PINDAI ULANG FOLDER"
                updateFolderState()
                updateAllFilesAccessState()
                resultText.text = result.getOrElse {
                    "Pemindaian tidak selesai: ${it.message ?: "penyedia folder tidak dapat dibaca."}"
                }
            }
        }
    }

    private fun scanTree(treeUri: Uri): String {
        val resolver = contentResolver
        val pending = ArrayDeque<Pair<String, Int>>()
        pending.add(DocumentsContract.getTreeDocumentId(treeUri) to 0)
        val columns = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE
        )
        val reviewExtensions = setOf(
            "apk", "dex", "jar", "so", "elf", "exe", "sh", "bat",
            "cmd", "ps1", "vbs", "js", "msi"
        )
        val samples = mutableListOf<String>()
        val hashes = HashSet<String>()
        var directories = 0
        var files = 0
        var hashed = 0
        var skipped = 0
        var reviewCandidates = 0
        var duplicateHashes = 0
        var totalBytes = 0L
        var visited = 0
        var providerErrors = 0

        while (pending.isNotEmpty() && visited < MAX_ITEMS) {
            val (parentId, depth) = pending.removeFirst()
            val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentId)
            val cursor = runCatching { resolver.query(childrenUri, columns, null, null, null) }
                .getOrNull()
            if (cursor == null) {
                providerErrors++
                continue
            }
            cursor.use { rows ->
                val idColumn = rows.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                val nameColumn = rows.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                val mimeColumn = rows.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)
                if (idColumn < 0) {
                    providerErrors++
                    return@use
                }
                while (rows.moveToNext() && visited < MAX_ITEMS) {
                    visited++
                    val documentId = rows.getString(idColumn) ?: continue
                    val name = if (nameColumn >= 0) rows.getString(nameColumn).orEmpty() else "file-tanpa-nama"
                    val mime = if (mimeColumn >= 0) rows.getString(mimeColumn).orEmpty() else ""
                    if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                        directories++
                        if (depth < MAX_DEPTH) pending.add(documentId to depth + 1)
                        continue
                    }

                    files++
                    val extension = name.substringAfterLast('.', "").lowercase()
                    if (extension in reviewExtensions) {
                        reviewCandidates++
                        if (samples.size < 10) samples += name.take(90)
                    }

                    val remaining = MAX_TOTAL_BYTES - totalBytes
                    if (remaining <= 0L) {
                        skipped++
                        continue
                    }
                    val readLimit = minOf(MAX_FILE_BYTES, remaining)
                    val documentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, documentId)
                    val result = runCatching { hashDocument(documentUri, readLimit) }.getOrNull()
                    if (result == null) {
                        skipped++
                    } else {
                        hashed++
                        totalBytes += result.first
                        if (!hashes.add(result.second)) duplicateHashes++
                    }
                }
            }
        }

        val truncated = pending.isNotEmpty() || visited >= MAX_ITEMS
        return buildString {
            appendLine("PEMINDAIAN FOLDER SELESAI")
            appendLine("Folder: akses baca dari pilihan pengguna")
            appendLine("Direktori ditemukan: $directories")
            appendLine("File ditemukan: $files")
            appendLine("SHA-256 berhasil dihitung: $hashed")
            appendLine("Data dibaca: $totalBytes byte")
            appendLine("File dilewati / tidak terbaca / melewati batas: $skipped")
            appendLine("Hash duplikat dalam folder: $duplicateHashes")
            appendLine("File bertipe aplikasi atau skrip untuk ditinjau manual: $reviewCandidates")
            if (samples.isNotEmpty()) {
                appendLine()
                appendLine("Contoh file untuk ditinjau:")
                samples.forEach { appendLine("• $it") }
            }
            if (providerErrors > 0) appendLine("Folder yang tidak dapat dibaca: $providerErrors")
            if (truncated) appendLine("Batas $MAX_ITEMS item tercapai; sebagian isi folder belum diperiksa.")
            appendLine()
            append("Interpretasi: hash adalah sidik jari file, bukan verdict aman/berbahaya. Hash belum dicocokkan dengan threat-intelligence feed. File tidak dikirim ke server atau dijalankan.")
        }
    }

    private fun hashDocument(uri: Uri, maxBytes: Long): Pair<Long, String>? {
        val input = contentResolver.openInputStream(uri) ?: return null
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        input.use { stream ->
            val buffer = ByteArray(8192)
            while (true) {
                val count = stream.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                total += count
                if (total > maxBytes) return null
                digest.update(buffer, 0, count)
            }
        }
        val hash = digest.digest().joinToString("") { "%02x".format(it) }
        return total to hash
    }

    private fun hasAllFilesAccess(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && Environment.isExternalStorageManager()

    private fun updateAllFilesAccessState() {
        if (!::allFilesStatus.isInitialized) return
        val granted = hasAllFilesAccess()
        allFilesStatus.text = if (granted) {
            "AKSES AKTIF • Pemindaian baca penyimpanan bersama utama tersedia."
        } else {
            "BELUM AKTIF • Tidak ada pemindaian luas sebelum kamu menyetujuinya di Pengaturan."
        }
        allFilesScanButton.isEnabled = granted && !scanning
    }

    private fun openAllFilesAccessSettings() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        val appSettings = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION).apply {
            data = Uri.parse("package:$packageName")
        }
        try {
            startActivity(appSettings)
        } catch (_: Exception) {
            startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
        }
    }

    private fun startSharedStorageScan() {
        if (!hasAllFilesAccess()) {
            openAllFilesAccessSettings()
            return
        }
        if (scanning) return
        scanning = true
        scanButton.isEnabled = false
        if (::allFilesScanButton.isInitialized) {
            allFilesScanButton.text = "MEMINDAI PENYIMPANAN..."
            allFilesScanButton.isEnabled = false
        }
        resultText.text = "Memindai file yang dapat dibaca pada penyimpanan bersama utama..."
        worker.execute {
            val result = runCatching { scanPrimarySharedStorage() }
            runOnUiThread {
                scanning = false
                updateFolderState()
                updateAllFilesAccessState()
                allFilesScanButton.text = "PINDAI ULANG PENYIMPANAN BERSAMA"
                resultText.text = result.getOrElse {
                    "Pemindaian penyimpanan bersama tidak selesai: ${it.message ?: "akses file tidak tersedia."}"
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun scanPrimarySharedStorage(): String {
        val root = Environment.getExternalStorageDirectory().canonicalFile
        require(root.exists() && root.isDirectory && root.canRead()) {
            "Penyimpanan bersama utama tidak dapat dibaca."
        }
        val rootPath = root.path
        val prefix = rootPath.trimEnd(File.separatorChar) + File.separator
        val pending = ArrayDeque<File>()
        pending.add(root)
        val reviewExtensions = setOf(
            "apk", "dex", "jar", "so", "elf", "exe", "sh", "bat",
            "cmd", "ps1", "vbs", "js", "msi"
        )
        val hashes = HashSet<String>()
        val samples = mutableListOf<String>()
        var directories = 0
        var files = 0
        var hashed = 0
        var skipped = 0
        var candidates = 0
        var duplicateHashes = 0
        var errors = 0
        var visited = 0
        var totalBytes = 0L

        while (pending.isNotEmpty() && visited < MAX_ITEMS) {
            val current = pending.removeFirst()
            visited++
            val canonical = runCatching { current.canonicalFile }.getOrNull()
            if (canonical == null || Files.isSymbolicLink(current.toPath())) {
                skipped++
                continue
            }
            val path = canonical.path
            if (path != rootPath && !path.startsWith(prefix)) {
                skipped++
                continue
            }
            val relative = if (path == rootPath) "" else path.removePrefix(prefix).replace(File.separatorChar, '/')
            if (relative == "Android/data" || relative.startsWith("Android/data/") ||
                relative == "Android/obb" || relative.startsWith("Android/obb/")) {
                skipped++
                continue
            }

            if (canonical.isDirectory) {
                directories++
                val children = canonical.listFiles()
                if (children == null) {
                    errors++
                    continue
                }
                children.forEach { child ->
                    if (Files.isSymbolicLink(child.toPath())) skipped++ else pending.add(child)
                }
                continue
            }
            if (!canonical.isFile) {
                skipped++
                continue
            }

            files++
            val extension = canonical.name.substringAfterLast('.', "").lowercase()
            if (extension in reviewExtensions) {
                candidates++
                if (samples.size < 10) samples += relative.take(100)
            }
            val remaining = MAX_TOTAL_BYTES - totalBytes
            if (remaining <= 0L || !canonical.canRead()) {
                skipped++
                continue
            }
            val readLimit = minOf(MAX_FILE_BYTES, remaining)
            val result = runCatching { hashLocalFile(canonical, readLimit) }.getOrNull()
            if (result == null) {
                skipped++
            } else {
                hashed++
                totalBytes += result.first
                if (!hashes.add(result.second)) duplicateHashes++
            }
        }

        val truncated = pending.isNotEmpty() || visited >= MAX_ITEMS
        return buildString {
            appendLine("PEMINDAIAN PENYIMPANAN BERSAMA SELESAI")
            appendLine("Cakupan: penyimpanan bersama utama yang dapat dibaca Android")
            appendLine("Direktori ditemukan: $directories")
            appendLine("File ditemukan: $files")
            appendLine("SHA-256 berhasil dihitung: $hashed")
            appendLine("Data dibaca: $totalBytes byte")
            appendLine("File dilewati / tidak terbaca / melewati batas: $skipped")
            appendLine("Hash duplikat dalam penyimpanan: $duplicateHashes")
            appendLine("File bertipe aplikasi atau skrip untuk ditinjau manual: $candidates")
            if (samples.isNotEmpty()) {
                appendLine()
                appendLine("Contoh file untuk ditinjau:")
                samples.forEach { appendLine("• $it") }
            }
            if (errors > 0) appendLine("Direktori yang tidak dapat dibaca: $errors")
            if (truncated) appendLine("Batas $MAX_ITEMS item tercapai; sebagian penyimpanan belum diperiksa.")
            appendLine()
            append("Interpretasi: pemindaian ini hanya membaca dan menghitung hash. File tidak diubah, dihapus, dijalankan, atau diunggah. Hash belum dicocokkan dengan database ancaman. Android tetap melindungi data privat aplikasi lain dan area sistem.")
        }
    }

    private fun hashLocalFile(file: File, maxBytes: Long): Pair<Long, String>? {
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        FileInputStream(file).use { stream ->
            val buffer = ByteArray(8192)
            while (true) {
                val count = stream.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                total += count
                if (total > maxBytes) return null
                digest.update(buffer, 0, count)
            }
        }
        return total to digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun visiblePackageCount(): Int = runCatching {
        @Suppress("DEPRECATION")
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            packageManager.getInstalledApplications(
                android.content.pm.PackageManager.ApplicationInfoFlags.of(0L)
            ).size
        } else {
            packageManager.getInstalledApplications(0).size
        }
    }.getOrDefault(-1)

    private fun card() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(15), dp(15), dp(15), dp(15))
        background = rounded(cardColor, 16)
    }

    private fun text(value: String, size: Float, color: Int, bold: Boolean = false) =
        TextView(this).apply {
            text = value
            textSize = size
            setTextColor(color)
            if (bold) setTypeface(typeface, Typeface.BOLD)
        }

    private fun actionButton(value: String, primary: Boolean) = Button(this).apply {
        text = value
        isAllCaps = false
        textSize = 13f
        setTextColor(if (primary) Color.rgb(7, 24, 28) else mainText)
        backgroundTintList = android.content.res.ColorStateList.valueOf(
            if (primary) accent else Color.rgb(35, 54, 70)
        )
    }

    private fun rounded(color: Int, radius: Int) = GradientDrawable().apply {
        setColor(color)
        cornerRadius = dp(radius).toFloat()
    }

    private fun space(height: Int) = TextView(this).apply {
        this.height = dp(height)
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()
    private fun match() = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
    )
    private fun matchTop(top: Int) = match().apply { topMargin = dp(top) }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    companion object {
        private const val PREFS = "zeiyan_permission_center"
        private const val KEY_TREE_URI = "selected_tree_uri"
        private const val REQUEST_TREE = 4110
        private const val MAX_ITEMS = 1500
        private const val MAX_DEPTH = 18
        private const val MAX_FILE_BYTES = 32L * 1024L * 1024L
        private const val MAX_TOTAL_BYTES = 256L * 1024L * 1024L
    }
}
