package com.zeiyan.security

/**
 * Deterministic follow-up planner. It never starts a scan or changes device settings.
 * A task marked REQUIRES_USER_ACTION only opens an appropriate Android screen or
 * an existing user-driven file picker after the user taps its button.
 */
enum class AdaptiveScanStatus(val label: String) {
    COMPLETED("SELESAI"),
    REQUIRES_USER_ACTION("PERLU TINDAKAN PENGGUNA"),
    NOT_NEEDED("TIDAK DIPERLUKAN SAAT INI"),
    UNAVAILABLE("BELUM DIDUKUNG ANDROID / VERSI INI")
}

enum class AdaptiveScanAction {
    OPEN_SYSTEM_UPDATES,
    OPEN_SECURITY_SETTINGS,
    OPEN_DEVELOPER_OPTIONS,
    OPEN_FILE_INSPECTOR
}

data class AdaptiveScanTask(
    val id: String,
    val title: String,
    val status: AdaptiveScanStatus,
    val reason: String,
    val action: AdaptiveScanAction? = null,
    val actionLabel: String? = null
)

data class AdaptiveScanPlan(
    val summary: String,
    val tasks: List<AdaptiveScanTask>,
    val coverageNote: String
)

object AdaptiveScanPlanner {
    fun build(report: ScanReport): AdaptiveScanPlan {
        val tasks = mutableListOf<AdaptiveScanTask>()

        tasks += AdaptiveScanTask(
            id = "baseline",
            title = "Postur perangkat dan inventaris aplikasi",
            status = AdaptiveScanStatus.COMPLETED,
            reason = "Pemeriksaan lokal sudah membaca security patch, kunci layar, status ADB/developer options, dan metadata paket yang terlihat."
        )

        if (report.patchAgeDays == null || report.patchAgeDays > 180L) {
            tasks += AdaptiveScanTask(
                id = "system_update",
                title = "Periksa pembaruan keamanan Android",
                status = AdaptiveScanStatus.REQUIRES_USER_ACTION,
                reason = if (report.patchAgeDays == null) {
                    "Tanggal patch tidak dapat dipastikan. Periksa halaman pembaruan resmi perangkat secara manual."
                } else {
                    "Patch yang dilaporkan berusia ${report.patchAgeDays} hari. ZEIYAN tidak dapat memasang pembaruan untukmu."
                },
                action = AdaptiveScanAction.OPEN_SYSTEM_UPDATES,
                actionLabel = "BUKA PEMBARUAN SISTEM"
            )
        }

        if (report.secureLockEnabled == false) {
            tasks += AdaptiveScanTask(
                id = "screen_lock",
                title = "Tinjau pengaturan kunci layar",
                status = AdaptiveScanStatus.REQUIRES_USER_ACTION,
                reason = "Android melaporkan belum ada kredensial kunci layar. Pengguna perlu meninjau dan mengatur sendiri.",
                action = AdaptiveScanAction.OPEN_SECURITY_SETTINGS,
                actionLabel = "BUKA PENGATURAN KEAMANAN"
            )
        }

        if (report.adbEnabled == true || report.developerOptionsEnabled == true) {
            tasks += AdaptiveScanTask(
                id = "developer_options",
                title = "Tinjau Opsi Pengembang dan USB debugging",
                status = AdaptiveScanStatus.REQUIRES_USER_ACTION,
                reason = "Opsi pengembang atau ADB aktif. Ini dapat wajar saat pengembangan, tetapi sebaiknya ditinjau jika tidak sedang digunakan.",
                action = AdaptiveScanAction.OPEN_DEVELOPER_OPTIONS,
                actionLabel = "BUKA OPSI PENGEMBANG"
            )
        }

        val appReviewCandidates = report.appInventory.count { app ->
            !app.isSystemApp && (
                app.isDebuggable ||
                    (app.installer == "Tidak diketahui" && app.grantedSensitivePermissions.isNotEmpty())
                )
        }

        if (appReviewCandidates > 0) {
            tasks += AdaptiveScanTask(
                id = "apk_review",
                title = "Tinjau APK pilihan secara statis",
                status = AdaptiveScanStatus.REQUIRES_USER_ACTION,
                reason = "$appReviewCandidates aplikasi non-sistem memiliki kombinasi metadata yang layak ditinjau. Ini bukan bukti malware; ZEIYAN tidak mengekstrak APK terpasang secara otomatis. Pilih file APK yang kamu miliki untuk analisis statis.",
                action = AdaptiveScanAction.OPEN_FILE_INSPECTOR,
                actionLabel = "PILIH APK UNTUK DIPERIKSA"
            )
        } else {
            tasks += AdaptiveScanTask(
                id = "apk_review",
                title = "Analisis APK tambahan",
                status = AdaptiveScanStatus.NOT_NEEDED,
                reason = "Inventaris saat ini tidak menunjukkan kombinasi metadata yang memicu tindak lanjut otomatis. Pemeriksaan APK manual tetap tersedia kapan saja."
            )
        }

        tasks += AdaptiveScanTask(
            id = "runtime_visibility",
            title = "Analisis proses privat dan perilaku runtime aplikasi lain",
            status = AdaptiveScanStatus.UNAVAILABLE,
            reason = "Android membatasi akses lintas-aplikasi. Versi ini tidak membaca data privat aplikasi lain, tidak menjalankan APK, dan tidak memantau seluruh proses atau lalu lintas perangkat."
        )

        val actionCount = tasks.count { it.status == AdaptiveScanStatus.REQUIRES_USER_ACTION }
        val summary = when {
            actionCount > 0 -> "$actionCount tindak lanjut tersedia; belum ada yang dijalankan tanpa pilihan pengguna."
            else -> "Tidak ada tindak lanjut tambahan yang diwajibkan oleh bukti lokal saat ini."
        }

        return AdaptiveScanPlan(
            summary = summary,
            tasks = tasks,
            coverageNote = "Planner berbasis aturan deterministik, bukan AI generatif. Tombol hanya membuka fitur yang sudah tersedia atau halaman Pengaturan Android; planner tidak mengaktifkan izin, mengubah konfigurasi, atau menjalankan scan diam-diam."
        )
    }
}
