package com.zeiyan.security

/**
 * Local evidence correlation for static APK triage.
 * Score is a review-priority heuristic, never a malware probability or verdict.
 */
data class ThreatAssessment(
    val score: Int,
    val riskBand: String,
    val evidenceStrength: String,
    val matchedSignals: List<String>,
    val correlatedPatterns: List<String>,
    val coverageNote: String,
    val explanation: String
)

object ThreatCorrelationEngine {
    private data class Signal(val label: String, val points: Int, val detail: String)
    private data class Pattern(val label: String, val points: Int, val detail: String)

    fun assess(
        requestedPermissions: List<String>,
        debuggable: Boolean,
        exportedWithoutPermission: Int,
        dexGroups: Map<String, List<String>>,
        urlCount: Int,
        dexFilesScanned: Int,
        dexScanError: String? = null
    ): ThreatAssessment {
        val permissions = requestedPermissions.map { it.lowercase() }.toSet()
        val indicators = dexGroups.values.flatten().map { it.lowercase() }.toSet()
        fun permission(vararg suffixes: String) =
            permissions.any { p -> suffixes.any { p.endsWith(it.lowercase()) } }
        fun indicator(vararg fragments: String) =
            indicators.any { item -> fragments.any { item.contains(it.lowercase()) } }

        val anti = dexGroups.filterKeys { it.contains("anti-analysis", true) }.values.flatten().distinct()
        val dynamic = dexGroups.filterKeys { it.contains("dynamic code", true) }.values.flatten().distinct()
        val controls = dexGroups.filterKeys { it.contains("sensitive control", true) }.values.flatten().distinct()
        val boot = dexGroups.filterKeys { it.contains("boot", true) }.values.flatten().distinct()
        val remote = dexGroups.filterKeys {
            it.contains("redirection", true) || it.contains("remote content", true)
        }.values.flatten().distinct()

        val hasAnti = anti.isNotEmpty()
        val hasDynamic = dynamic.isNotEmpty()
        val hasAccessibility = controls.any { it.contains("accessibility", true) }
        val hasAdmin = controls.any { it.contains("deviceadmin", true) }
        val hasOverlay = permission("system_alert_window") || controls.any { it.contains("system_alert_window", true) }
        val hasInstall = permission("request_install_packages") || controls.any { it.contains("request_install_packages", true) }
        val hasBoot = boot.isNotEmpty() || indicator("boot_completed", "quickboot_poweron")
        val hasSms = permission("read_sms", "send_sms", "receive_sms", "receive_mms", "receive_wap_push")
        val hasCallLog = permission("read_call_log", "write_call_log", "process_outgoing_calls")
        val hasRemote = remote.isNotEmpty() || urlCount > 0

        val signals = mutableListOf<Signal>()
        if (hasAnti) signals += Signal(
            "Indikator anti-analysis", 5,
            "Terdapat ${anti.size} string terkait debugger, emulator, atau framework instrumentasi."
        )
        if (hasDynamic) signals += Signal(
            "Pemuatan kode dinamis", 7,
            "Indikator: ${dynamic.take(5).joinToString(", ")}."
        )
        if (hasAccessibility) signals += Signal(
            "Kontrol Accessibility", 5,
            "Ditemukan referensi Accessibility Service; fitur ini sensitif tetapi dapat sah."
        )
        if (hasAdmin) signals += Signal(
            "Kontrol Device Admin", 4,
            "Ditemukan referensi komponen Device Admin; periksa alasan dan persetujuannya."
        )
        if (hasOverlay) signals += Signal(
            "Izin overlay", 4,
            "APK meminta atau mereferensikan kemampuan tampil di atas aplikasi lain."
        )
        if (hasInstall) signals += Signal(
            "Permintaan instalasi paket", 4,
            "APK meminta atau mereferensikan kemampuan meminta pemasangan paket lain."
        )
        if (hasBoot) signals += Signal(
            "Aktivasi saat boot", 4,
            "Ditemukan indikator penerimaan peristiwa boot atau aktivasi latar belakang."
        )
        if (hasSms) signals += Signal(
            "Akses SMS", 6,
            "APK meminta setidaknya satu izin SMS; kecocokan dengan fungsi aplikasi perlu diperiksa."
        )
        if (hasCallLog) signals += Signal(
            "Akses riwayat panggilan", 5,
            "APK meminta izin terkait riwayat atau pengelolaan panggilan."
        )

        val otherSensitive = listOf(
            permission("access_fine_location", "access_coarse_location", "access_background_location"),
            permission("read_contacts", "write_contacts", "get_accounts"),
            permission("camera"),
            permission("record_audio")
        ).count { it }
        if (otherSensitive > 0) signals += Signal(
            "Izin sensitif lainnya", minOf(5, otherSensitive * 2),
            "Terdapat ${otherSensitive} kelompok izin lokasi, kontak, kamera, atau mikrofon."
        )
        if (debuggable) signals += Signal(
            "Build debuggable", 2,
            "Flag debuggable aktif; ini umum pada build pengembangan dan perlu konteks."
        )
        if (hasRemote) signals += Signal(
            "Penanganan URL/konten jarak jauh", 2,
            "Ditemukan ${remote.size} indikator jaringan/pengalihan dan ${urlCount} URL literal. URL saja bukan bukti berbahaya."
        )
        if (exportedWithoutPermission > 0) signals += Signal(
            "Komponen exported tanpa permission", minOf(4, exportedWithoutPermission),
            "Terdapat ${exportedWithoutPermission} komponen tanpa permission pembatas pada metadata; tinjau implementasi dan intent-filter."
        )

        val patterns = mutableListOf<Pattern>()
        if (hasAnti && hasDynamic) patterns += Pattern(
            "Anti-analysis + pemuatan kode dinamis", 20,
            "Kedua kelompok muncul bersama; pemuatan kode dinamis dapat menyulitkan pemeriksaan statis."
        )
        if (hasAccessibility && hasOverlay) patterns += Pattern(
            "Accessibility + overlay", 16,
            "Dua kemampuan antarmuka sensitif muncul bersama. Aplikasi sah juga dapat membutuhkannya."
        )
        if (hasSms && hasBoot && hasRemote) patterns += Pattern(
            "SMS + aktivasi boot + jaringan", 18,
            "Akses SMS, aktivasi boot, dan penanganan jaringan terdeteksi bersamaan."
        )
        if (hasDynamic && hasBoot && (hasSms || hasAccessibility || hasAdmin || hasInstall)) patterns += Pattern(
            "Pemuatan dinamis + aktivasi boot + kemampuan sensitif", 16,
            "Pemuatan dinamis dan aktivasi boot muncul bersama kemampuan sensitif."
        )
        if (hasAccessibility && hasInstall && hasRemote) patterns += Pattern(
            "Accessibility + instalasi paket + jaringan", 12,
            "Akses antarmuka, permintaan instalasi, dan koneksi/konten jarak jauh muncul bersama."
        )

        val score = (signals.sumOf { it.points } + patterns.sumOf { it.points }).coerceIn(0, 100)
        val band = when {
            score >= 80 -> "SANGAT TINGGI"
            score >= 60 -> "TINGGI"
            score >= 35 -> "MENENGAH"
            score >= 15 -> "RENDAH"
            else -> "INDIKATOR TERBATAS"
        }
        val strength = when {
            dexScanError != null || dexFilesScanned == 0 -> "TERBATAS • cakupan DEX tidak lengkap"
            patterns.size >= 2 && signals.size >= 4 -> "KUAT • beberapa kelompok bukti saling berkaitan"
            patterns.isNotEmpty() -> "SEDANG • terdapat pola yang perlu ditinjau"
            signals.size >= 3 -> "SEDANG • beberapa indikator terpisah"
            else -> "TERBATAS • bukti korelasi masih sedikit"
        }
        val coverage = when {
            dexScanError != null -> "Pemindaian DEX tidak lengkap: ${dexScanError}"
            dexFilesScanned == 0 -> "Tidak ada file DEX yang berhasil dipindai; penilaian terutama berdasarkan metadata APK."
            else -> "${dexFilesScanned} file DEX dipindai; korelasi memakai metadata dan string statis terbatas."
        }
        val explanation = when {
            patterns.isNotEmpty() -> "Skor adalah prioritas pemeriksaan berdasarkan kombinasi indikator, bukan probabilitas malware."
            signals.isNotEmpty() -> "Ada indikator yang perlu dicocokkan dengan fungsi aplikasi; belum ada pola gabungan kuat pada aturan v1."
            else -> "Aturan v1 tidak menemukan indikator yang cocok. Ini tidak membuktikan APK aman atau bebas teknik yang tidak terdeteksi."
        }

        return ThreatAssessment(
            score, band, strength,
            signals.map { "${it.label}: ${it.detail}" },
            patterns.map { "${it.label}: ${it.detail}" },
            coverage, explanation
        )
    }
}
