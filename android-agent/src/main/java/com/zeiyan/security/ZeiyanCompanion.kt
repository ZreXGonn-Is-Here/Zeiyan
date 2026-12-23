package com.zeiyan.security

class ZeiyanCompanion {
    fun reply(question: String, report: ScanReport?): String {
        val q = question.trim().lowercase()
        if (q.isEmpty()) {
            return "Tulis pertanyaan tentang keamanan perangkat atau hasil pemeriksaan."
        }

        if (q.contains("patch") || q.contains("pembaruan") || q.contains("security update")) {
            if (report == null) {
                return "Security patch adalah kumpulan perbaikan keamanan Android. Jalankan pemeriksaan ZEIYAN dahulu agar aku bisa menjelaskan tanggal patch yang dilaporkan perangkat."
            }
            val age = report.patchAgeDays?.let { it.toString() + " hari" } ?: "belum dapat dihitung"
            return "Perangkat melaporkan security patch " + report.securityPatch + " (umur sekitar " + age + "). Patch yang lebih lama berarti perangkat mungkin belum menerima perbaikan keamanan terbaru. Ini bukan bukti infeksi. Periksa Pengaturan > Pembaruan sistem untuk melihat pembaruan resmi."
        }

        if (q.contains("adb") || q.contains("debugging")) {
            val finding = report?.findings?.firstOrNull { it.id == "device.adb_enabled" }
            return if (finding != null) {
                "ZEIYAN mendeteksi ADB aktif. ADB adalah fitur debugging Android untuk komunikasi dengan komputer yang diotorisasi. Matikan USB debugging jika tidak sedang dipakai, lalu tinjau daftar komputer yang pernah diotorisasi. Status ini sendiri tidak membuktikan perangkat diretas."
            } else if (report == null) {
                "ADB adalah Android Debug Bridge, fitur untuk debugging melalui komputer. Jalankan pemeriksaan untuk melihat apakah status ADB dapat dibaca pada perangkat ini."
            } else {
                "Pada pemeriksaan terakhir, ADB tidak dilaporkan aktif. Status bisa berubah setelah pemindaian."
            }
        }

        if (q.contains("kunci layar") || q.contains("pin") || q.contains("password") || q.contains("sandi")) {
            val secure = report?.findings?.any { it.id == "device.lock.enabled" } == true
            return if (report == null) {
                "Kunci layar membantu mencegah orang lain membuka perangkat secara langsung. Jalankan pemeriksaan agar ZEIYAN dapat membaca apakah Android melaporkan kunci layar yang aman."
            } else if (secure) {
                "Android melaporkan bahwa kunci layar aktif. Pertahankan PIN atau sandi yang tidak mudah ditebak dan jangan bagikan kepada orang lain."
            } else {
                "Pemeriksaan terakhir belum mengonfirmasi kunci layar. Atur PIN atau sandi melalui Pengaturan Android."
            }
        }

        if (q.contains("virus") || q.contains("malware") || q.contains("terinfeksi") || q.contains("diretas") || q.contains("hack")) {
            return if (report == null) {
                "Aku belum punya data pemeriksaan perangkat. Jalankan pemeriksaan lokal dahulu. ZEIYAN 0.1 belum melakukan pemindaian malware penuh, jadi aku tidak akan menyimpulkan perangkat terinfeksi atau bersih tanpa bukti."
            } else {
                "Hasil terakhir berisi " + report.findings.size + " catatan pemeriksaan konfigurasi dan perangkat. Ini belum merupakan pemindaian malware penuh. Tidak ada kesimpulan infeksi yang bisa dibuat hanya dari hasil ini. Buka setiap temuan untuk melihat bukti dan langkah aman."
            }
        }

        if (q.contains("hasil") || q.contains("scan") || q.contains("pemeriksaan")) {
            if (report == null) {
                return "Belum ada hasil pemeriksaan. Tekan tombol Jalankan pemeriksaan lokal di atas."
            }
            val high = report.findings.count { it.severity == FindingSeverity.HIGH }
            val medium = report.findings.count { it.severity == FindingSeverity.MEDIUM }
            return "Pemeriksaan terakhir pada " + report.scannedAt + ". Ada " + high + " temuan HIGH dan " + medium + " temuan MEDIUM. Baca bukti serta rekomendasi masing-masing temuan. Ingat, cakupan ZEIYAN 0.1 masih terbatas."
        }

        if (q.contains("izin") || q.contains("permission") || q.contains("akses")) {
            return "Izin sensitif seperti kamera, mikrofon, lokasi, kontak, dan SMS dapat dibutuhkan oleh fungsi aplikasi. Izin bukan bukti bahwa aplikasi berbahaya. Tinjau apakah izin sesuai fungsi aplikasi melalui Pengaturan > Aplikasi > Izin."
        }

        if (q.contains("aman") || q.contains("safe") || q.contains("bersih")) {
            return if (report == null) {
                "Belum ada data yang diperiksa. Jalankan pemeriksaan lokal terlebih dahulu. Bahkan hasil tanpa temuan tinggi bukan jaminan bebas malware."
            } else {
                "ZEIYAN tidak bisa menjamin perangkat sepenuhnya aman. Pemeriksaan terakhir hanya mencakup konfigurasi dan metadata yang diizinkan Android. Gunakan pembaruan resmi dan fitur keamanan bawaan perangkat juga."
            }
        }

        return "Aku adalah Zeiyan Companion versi offline. Saat ini aku bisa menjelaskan security patch, ADB, kunci layar, izin aplikasi, dan hasil pemeriksaan lokal. Koneksi ke AI backend belum diaktifkan, jadi aku tidak akan berpura-pura sedang memakai model AI online."
    }
}
