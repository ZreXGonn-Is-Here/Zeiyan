package com.zeiyan.security

/**
 * Single source of truth for assistant-facing feature knowledge.
 *
 * Keep entries aligned with real buttons, activities and consent gates.
 * This registry describes and recommends actions; it never executes them.
 */
enum class FeatureAvailability(val label: String) {
    AVAILABLE("TERSEDIA"),
    CONDITIONAL("TERSEDIA DENGAN SYARAT"),
    LIMITED("TERBATAS")
}

data class ZeiyanFeature(
    val id: String,
    val name: String,
    val availability: FeatureAvailability,
    val location: String,
    val entryPoint: String,
    val steps: List<String>,
    val prerequisites: String,
    val boundaries: String,
    val assistantGuidance: String
)

object FeatureIntelligenceEngine {
    val features: List<ZeiyanFeature> = listOf(
        ZeiyanFeature(
            id = "local_security_scan",
            name = "Pemeriksaan keamanan lokal",
            availability = FeatureAvailability.AVAILABLE,
            location = "Halaman utama",
            entryPoint = "JALANKAN PEMERIKSAAN LOKAL",
            steps = listOf("Buka halaman utama ZEIYAN.", "Tekan JALANKAN PEMERIKSAAN LOKAL.", "Tunggu sampai status pemeriksaan selesai, lalu baca kartu temuan."),
            prerequisites = "Tidak memerlukan pendaftaran server atau persetujuan unggah.",
            boundaries = "Membaca postur Android dan metadata aplikasi yang dapat diakses. Bukan pemindaian malware penuh dan tidak membuktikan perangkat bersih.",
            assistantGuidance = "Untuk melihat kondisi dasar perangkat, arahkan pengguna ke tombol JALANKAN PEMERIKSAAN LOKAL di halaman utama."
        ),
        ZeiyanFeature(
            id = "file_hash_and_apk_static_analysis",
            name = "Pemeriksaan file dan analisis APK statis",
            availability = FeatureAvailability.AVAILABLE,
            location = "Aktivitas FileInspectorActivity dari halaman utama",
            entryPoint = "PERIKSA FILE / ANALISIS APK → PILIH FILE / APK",
            steps = listOf("Di halaman utama, tekan PERIKSA FILE / ANALISIS APK.", "Di halaman PEMERIKSAAN FILE & APK, tekan PILIH FILE / APK.", "Pilih satu file melalui pemilih dokumen Android.", "Tunggu hasil pemeriksaan lokal. Untuk APK, baca izin, komponen, sertifikat, indikator DEX, dan catatan korelasi."),
            prerequisites = "Pengguna memilih file secara langsung. Batas ukuran file 150 MiB.",
            boundaries = "File tidak dipasang, dijalankan, atau diunggah. Analisis APK statis tidak membuktikan perilaku runtime; hash belum dicocokkan dengan database reputasi eksternal.",
            assistantGuidance = "Untuk memeriksa APK, arahkan pengguna ke PERIKSA FILE / ANALISIS APK > PILIH FILE / APK. Jangan meminta pengguna memasang APK yang sedang ditinjau."
        ),
        ZeiyanFeature(
            id = "apk_result_to_dashboard",
            name = "Menghubungkan hasil analisis APK ke dashboard asisten",
            availability = FeatureAvailability.CONDITIONAL,
            location = "Halaman pemeriksaan file, lalu kembali ke halaman utama",
            entryPoint = "KIRIM HASIL KE DASHBOARD",
            steps = listOf("Selesaikan analisis file APK.", "Jika tombol KIRIM HASIL KE DASHBOARD muncul, tekan tombol itu.", "Kembali ke halaman utama; ringkasan APK akan tersedia untuk konteks asisten dan planner."),
            prerequisites = "Hanya tersedia setelah APK berhasil dianalisis dan menghasilkan penilaian.",
            boundaries = "Yang diteruskan adalah ringkasan metadata/indikator, bukan file APK mentah.",
            assistantGuidance = "Jika pengguna ingin AI menjelaskan hasil APK, minta mereka menekan KIRIM HASIL KE DASHBOARD setelah analisis selesai."
        ),
        ZeiyanFeature(
            id = "permission_and_app_settings",
            name = "Pusat perizinan dan akses",
            availability = FeatureAvailability.AVAILABLE,
            location = "Kartu PUSAT PERIZINAN & AKSES di halaman utama",
            entryPoint = "BUKA PUSAT PERIZINAN → PILIH FOLDER UNTUK DIPERIKSA",
            steps = listOf("Di halaman utama, tekan BUKA PUSAT PERIZINAN.", "Untuk cakupan terbatas, tekan PILIH FOLDER UNTUK DIPERIKSA lalu pilih folder melalui pemilih sistem Android.", "Tekan PINDAI FOLDER TERPILIH untuk menghitung SHA-256 dan meninjau tipe file secara lokal.", "Untuk pemindaian penyimpanan bersama yang lebih luas pada Android 11+, baca penjelasan All files access lalu buka Pengaturan dan aktifkan sendiri bila memang diperlukan.", "Kembali ke ZEIYAN dan tekan PINDAI PENYIMPANAN BERSAMA. Izin dapat dimatikan kembali di Pengaturan."),
            prerequisites = "Pemindaian folder memakai Android Storage Access Framework. Pemindaian penyimpanan bersama memerlukan MANAGE_EXTERNAL_STORAGE yang harus disetujui sendiri melalui Pengaturan Android 11+.",
            boundaries = "Mode folder hanya berlaku pada folder yang dipilih. Mode All files access membaca penyimpanan bersama utama, dibatasi 1.500 item, 32 MiB per file, dan 256 MiB total data. Akses ini sensitif, tidak wajib, dan perlu deklarasi serta persetujuan Google Play bila didistribusikan di Play. Data privat aplikasi lain dan area sistem tetap tidak dapat dibaca. Hash bukan verdict malware dan belum dicocokkan dengan threat-intelligence feed.",
            assistantGuidance = "Arahkan pengguna ke BUKA PUSAT PERIZINAN. Pilihan default adalah PILIH FOLDER UNTUK DIPERIKSA. Untuk pemindaian penyimpanan bersama yang lebih luas, pengguna dapat membuka PENGATURAN ALL FILES ACCESS pada Android 11+ setelah membaca penjelasannya. Jangan aktifkan izin untuk pengguna. Jelaskan cakupan dan bahwa hasil hash bukan verdict malware."
        ),
        ZeiyanFeature(
            id = "server_enrollment",
            name = "Koneksi online otomatis",
            availability = FeatureAvailability.CONDITIONAL,
            location = "Aktivitas ServerSettingsActivity",
            entryPoint = "KONEKSI ONLINE (OPSIONAL) → COBA HUBUNGKAN LAYANAN ONLINE",
            steps = listOf("Fitur lokal dapat langsung digunakan tanpa akun.", "Untuk membuat sesi online, buka KONEKSI ONLINE (OPSIONAL) lalu tekan COBA HUBUNGKAN LAYANAN ONLINE, atau setujui penggunaan fitur online yang memerlukannya.", "ZEIYAN membuat sesi Guest secara otomatis; tidak perlu kode admin, nama perangkat, atau login Google.", "Untuk memutus akses, tekan CABUT AKSES ONLINE."),
            prerequisites = "Memerlukan server yang dapat dijangkau. HTTP hanya diizinkan untuk localhost; server jarak jauh wajib memakai HTTPS.",
            boundaries = "Sesi Guest menggunakan ID acak, token yang disimpan aman di perangkat, dan masa aktif 30 hari. Pembuatan sesi dibatasi di server. Koneksi tidak berarti provider AI tersedia.",
            assistantGuidance = "Jangan meminta pengguna mendaftar manual. Arahkan ke KONEKSI ONLINE (OPSIONAL) > COBA HUBUNGKAN LAYANAN ONLINE jika mereka ingin menguji koneksi."

        ),
        ZeiyanFeature(
            id = "source_code_analysis",
            name = "Analisis kode statis pilihan",
            availability = FeatureAvailability.CONDITIONAL,
            location = "Aktivitas SourceCodeAnalyzerActivity",
            entryPoint = "ANALISIS KODE TERPILIH → PILIH FILE KODE → KIRIM & ANALISIS",
            steps = listOf("Di halaman utama, tekan ANALISIS KODE TERPILIH.", "Pastikan status server terhubung.", "Tekan PILIH FILE KODE dan pilih file kode yang memang ingin dianalisis.", "Baca pemberitahuan privasi, centang persetujuan pengiriman, lalu tekan KIRIM & ANALISIS."),
            prerequisites = "Memerlukan server yang dapat dijangkau, file kode pilihan yang didukung, dan persetujuan eksplisit sebelum konten kode dikirim. Sesi Guest dibuat otomatis.",
            boundaries = "Kode pilihan dikirim ke server untuk analisis. Jangan memilih file yang memuat rahasia, token, password, atau data pribadi. Ini bukan audit menyeluruh atas seluruh proyek.",
            assistantGuidance = "Untuk analisis kode, arahkan ke ANALISIS KODE TERPILIH. Tekankan bahwa file pilihan akan dikirim ke server hanya setelah pengguna menyetujui."
        ),
        ZeiyanFeature(
            id = "share_scan_report",
            name = "Berbagi laporan teks",
            availability = FeatureAvailability.CONDITIONAL,
            location = "Bagian laporan pada halaman utama",
            entryPoint = "BAGIKAN LAPORAN TEKS",
            steps = listOf("Jalankan pemeriksaan lokal.", "Gulir ke bagian laporan.", "Tekan BAGIKAN LAPORAN TEKS dan pilih aplikasi tujuan."),
            prerequisites = "Memerlukan laporan lokal yang sudah selesai.",
            boundaries = "Pengguna sendiri memilih aplikasi dan penerima. Tinjau isi laporan sebelum membagikannya.",
            assistantGuidance = "Untuk membagikan hasil scan, jalankan pemeriksaan dahulu lalu gunakan BAGIKAN LAPORAN TEKS di bagian laporan."
        ),
        ZeiyanFeature(
            id = "server_report_analysis",
            name = "Analisis laporan melalui server",
            availability = FeatureAvailability.CONDITIONAL,
            location = "Kartu ANALISIS SERVER ZEIYAN di bagian laporan",
            entryPoint = "KIRIM RINGKASAN KE SERVER (setelah persetujuan)",
            steps = listOf("Jalankan pemeriksaan lokal.", "Baca ringkasan data yang akan dikirim.", "Berikan persetujuan pada kartu laporan, lalu tekan tombol kirim yang tersedia. Sesi Guest dibuat otomatis."),
            prerequisites = "Memerlukan laporan lokal, koneksi jaringan, dan persetujuan khusus untuk laporan tersebut.",
            boundaries = "Mengirim ringkasan postur dan temuan yang diizinkan, bukan seluruh data perangkat. Kegagalan jaringan berarti analisis server belum selesai.",
            assistantGuidance = "Jelaskan data yang akan dikirim dan minta pengguna memeriksa persetujuan. Jangan menyatakan server telah menganalisis sebelum respons berhasil diterima."
        ),
        ZeiyanFeature(
            id = "offline_assistant",
            name = "Asisten ZEIYAN mode lokal",
            availability = FeatureAvailability.AVAILABLE,
            location = "Panel asisten mengambang di kanan bawah halaman utama",
            entryPoint = "Tombol mengambang Buka asisten ZEIYAN",
            steps = listOf("Tekan tombol asisten mengambang di kanan bawah.", "Ketik pertanyaan tentang hasil pemeriksaan atau fitur ZEIYAN.", "Tekan tombol kirim."),
            prerequisites = "Tidak memerlukan internet atau pendaftaran server.",
            boundaries = "Mode lokal menggunakan aturan dan jawaban terbatas, bukan model generatif. Jawaban hanya dapat merujuk data yang tersedia pada sesi.",
            assistantGuidance = "Pengguna dapat membuka panel asisten mengambang di kanan bawah. Mode lokal tersedia tanpa server, tetapi kemampuan jawabannya terbatas."
        ),
        ZeiyanFeature(
            id = "online_ai_chat",
            name = "Percakapan AI online",
            availability = FeatureAvailability.CONDITIONAL,
            location = "Panel asisten mengambang di kanan bawah halaman utama",
            entryPoint = "IZINKAN CHAT AI ONLINE UNTUK SESI INI",
            steps = listOf("Buka panel asisten.", "Baca pemberitahuan privasi.", "Centang IZINKAN CHAT AI ONLINE UNTUK SESI INI. Akses Guest dibuat otomatis ketika dibutuhkan.", "Kirim pertanyaan setelah status provider siap."),
            prerequisites = "Memerlukan server yang dapat dijangkau, provider AI yang benar-benar dikonfigurasi, koneksi internet, dan persetujuan sesi dari pengguna.",
            boundaries = "Sesi Guest tidak memerlukan login. Ketersediaan provider dapat berubah. Jika online gagal, aplikasi kembali ke jawaban lokal. Jangan mengklaim AI online aktif hanya karena server terhubung.",
            assistantGuidance = "Untuk chat online, centang IZINKAN CHAT AI ONLINE UNTUK SESI INI. Sesi Guest dibuat otomatis; periksa status provider. Jika server atau provider tidak tersedia, gunakan mode lokal."
        ),
        ZeiyanFeature(
            id = "adaptive_follow_up_plan",
            name = "Rencana tindak lanjut adaptif",
            availability = FeatureAvailability.CONDITIONAL,
            location = "Bagian rencana tindak lanjut pada halaman utama setelah pemeriksaan",
            entryPoint = "Tombol aksi pada tiap tugas planner jika tersedia",
            steps = listOf("Jalankan pemeriksaan lokal.", "Baca status tiap tugas: SELESAI, PERLU TINDAKAN PENGGUNA, TIDAK DIPERLUKAN SAAT INI, atau BELUM DIDUKUNG.", "Tekan tombol aksi hanya jika ingin membuka fitur atau halaman Pengaturan terkait."),
            prerequisites = "Dibentuk dari laporan lokal dan, bila ada, hasil APK pilihan.",
            boundaries = "Planner deterministik; tidak mengubah pengaturan, mengaktifkan izin, atau memulai pemeriksaan diam-diam. Tugas yang tidak didukung ditandai secara eksplisit.",
            assistantGuidance = "Bedakan tugas yang sudah selesai, membutuhkan tindakan pengguna, tidak diperlukan, dan belum didukung. Tombol planner hanya membuka tujuan yang dijelaskan."
        )
    )

    fun answerNavigation(question: String): String? {
        val q = question.lowercase()
        val asksNavigation = listOf("cara", "bagaimana", "dimana", "di mana", "buka", "gunakan", "pakai", "menu", "tombol", "fitur").any { q.contains(it) }
        if (!asksNavigation) return null

        if (listOf("fitur apa", "fitur yang ada", "fitur zeiyan", "apa saja fitur").any { q.contains(it) }) {
            return "Fitur ZEIYAN saat ini: pemeriksaan lokal; pemeriksaan file dan analisis APK; pusat perizinan; pendaftaran server; analisis kode pilihan; berbagi dan analisis laporan; asisten lokal/AI online bersyarat; serta rencana tindak lanjut adaptif. Tanyakan nama fitur untuk langkah penggunaannya. Beberapa fitur memerlukan server atau persetujuan."
        }

        val selected = when {
            listOf("apk", "file", "hash").any { q.contains(it) } -> features.first { it.id == "file_hash_and_apk_static_analysis" }
            listOf("kode", "source", "program").any { q.contains(it) } -> features.first { it.id == "source_code_analysis" }
            listOf("izin", "permission", "akses aplikasi").any { q.contains(it) } -> features.first { it.id == "permission_and_app_settings" }
            listOf("server", "daftar perangkat", "pendaftaran", "cabut akses").any { q.contains(it) } -> features.first { it.id == "server_enrollment" }
            listOf("bagikan", "share", "laporan teks").any { q.contains(it) } -> features.first { it.id == "share_scan_report" }
            listOf("chat online", "ai online", "ai daring", "percakapan online").any { it.contains(q) || q.contains(it) } -> features.first { it.id == "online_ai_chat" }
            listOf("asisten", "chat", "teman ai").any { q.contains(it) } -> features.first { it.id == "offline_assistant" }
            listOf("tindak lanjut", "planner", "rencana").any { q.contains(it) } -> features.first { it.id == "adaptive_follow_up_plan" }
            listOf("scan", "pemeriksaan", "pemindaian").any { q.contains(it) } -> features.first { it.id == "local_security_scan" }
            else -> return null
        }

        return buildString {
            append("FITUR: ${selected.name} • ${selected.availability.label}\n")
            append("Lokasi: ${selected.location}\nTombol: ${selected.entryPoint}\n")
            append("Langkah: ")
            append(selected.steps.joinToString(" "))
            append("\nSyarat: ${selected.prerequisites}")
            append("\nBatasan: ${selected.boundaries}")
        }
    }

    fun buildContext(): String = buildString {
        appendLine("ZEIYAN FEATURE REGISTRY • FITUR DAN NAVIGASI AKTUAL")
        appendLine("Pakai nama tombol persis. Jangan mengarang menu atau izin; tindakan dilakukan pengguna.")
        features.forEach { f ->
            appendLine("${f.id} | ${f.name} [${f.availability.label}]")
            appendLine("Rute: ${f.location} > ${f.entryPoint}.")
            appendLine("Cara: ${f.steps.joinToString(" ").take(100)} Syarat: ${f.prerequisites.take(75)} Batas: ${f.boundaries.take(90)}")
        }
        append("AI tidak membuka layar, mengubah pengaturan, memberi izin, menjalankan scan, mengirim data, atau mencabut akses.")
    }.take(3800)
}
