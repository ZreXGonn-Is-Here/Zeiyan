package com.zeiyan.security

class ZeiyanCompanion {
    fun reply(
        question: String,
        report: ScanReport?,
        analystPlanSummary: String? = null,
        apkReview: ApkReviewContext? = null
    ): String {
        val q = question.trim().lowercase()
        if (q.isEmpty()) {
            return "Tulis pertanyaan tentang keamanan perangkat atau hasil pemeriksaan."
        }

        FeatureIntelligenceEngine.answerNavigation(q)?.let { return it }


        if (q.contains("rekomendasi") || q.contains("tindak lanjut") || q.contains("rencana server") || q.contains("analisis server")) {
            return analystPlanSummary?.takeIf { it.isNotBlank() }?.let {
                "Rencana tindak lanjut dari server: " + it +
                    "\n\nRencana ini disusun dari ringkasan laporan yang disetujui untuk dikirim. Tindakan tambahan tetap memerlukan pilihan dan persetujuan pengguna."
            } ?: if (report == null) {
                "Belum ada hasil pemindaian lokal yang bisa dijadikan dasar rencana. Jalankan pemeriksaan terlebih dahulu."
            } else {
                "Belum ada rencana server pada sesi ini. Hasil lokal tersedia, tetapi laporan belum berhasil dianalisis server atau belum dikirim dengan persetujuan."
            }
        }

        if (q.contains("temuan") || q.contains("high") || q.contains("medium") || q.contains("detail") || q.contains("bukti")) {
            if (report == null) {
                return "Belum ada hasil pemeriksaan. Jalankan pemeriksaan lokal dahulu agar aku bisa merujuk temuan yang benar-benar tercatat."
            }
            val matching = report.findings.filter { finding ->
                val terms = listOf(finding.title, finding.category, finding.id, finding.evidence, finding.explanation)
                terms.any { term -> q.split(Regex("\\s+")).filter { it.length >= 4 }.any { term.contains(it, true) } }
            }
            val selected = when {
                matching.isNotEmpty() -> matching
                q.contains("high") -> report.findings.filter { it.severity == FindingSeverity.HIGH }
                q.contains("medium") -> report.findings.filter { it.severity == FindingSeverity.MEDIUM }
                else -> report.findings.filter {
                    it.severity == FindingSeverity.HIGH || it.severity == FindingSeverity.MEDIUM
                }
            }
            if (selected.isEmpty()) {
                return "Tidak ada temuan yang cocok dengan pertanyaan itu pada laporan terakhir. Itu tidak berarti seluruh perangkat bebas risiko; cakupan pemeriksaan tetap terbatas."
            }
            return selected.take(4).joinToString("\n\n") { finding ->
                "[" + finding.severity.label + "] " + finding.title +
                    "\nBukti: " + finding.evidence +
                    "\nPenjelasan: " + finding.explanation +
                    "\nLangkah aman: " + finding.recommendation
            } + "\n\nTingkat temuan adalah prioritas peninjauan, bukan bukti bahwa perangkat terinfeksi."
        }

        if (q.contains("apk") || q.contains("file pilihan") || q.contains("analisis file")) {
            val apk = apkReview ?: return "Belum ada hasil analisis APK yang dikirim ke dashboard. Pilih APK melalui tombol pemeriksaan file; file akan dianalisis lokal dan tidak dipasang atau dijalankan."
            val patterns = if (apk.correlatedPatterns.isEmpty()) {
                "Belum ada pola gabungan yang cocok dengan aturan saat ini."
            } else {
                apk.correlatedPatterns.take(4).joinToString("\n• ", prefix = "• ")
            }
            val signals = if (apk.matchedSignals.isEmpty()) {
                "Tidak ada indikator dari daftar aturan yang cocok."
            } else {
                apk.matchedSignals.take(4).joinToString("\n• ", prefix = "• ")
            }
            return "Hasil APK: ${apk.packageName}\nSkor prioritas tinjauan: ${apk.score}/100 (${apk.riskBand})\nKekuatan bukti: ${apk.evidenceStrength}\n\nPola berkorelasi:\n$patterns\n\nIndikator pendukung:\n$signals\n\nCakupan: ${apk.coverageNote}\n\nSkor ini bukan probabilitas malware atau vonis. String statis dapat tidak aktif atau digunakan aplikasi sah; pemeriksaan ini tidak membuktikan perilaku runtime."
        }

        if (q.contains("aplikasi") || q.contains("app") || q.contains("inventaris")) {
            val data = report ?: return "Belum ada inventaris dari pemeriksaan. Jalankan pemindaian lokal terlebih dahulu."
            return "Inventaris lokal mencatat " + data.appInventory.size +
                " paket yang dapat dibaca, dengan " + data.appsWithGrantedSensitivePermissions +
                " aplikasi memiliki izin sensitif aktif. Nama paket dan detail inventaris diproses di perangkat; laporan postur server tidak mengirim daftar nama paket. Izin sensitif sendiri bukan bukti malware."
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
