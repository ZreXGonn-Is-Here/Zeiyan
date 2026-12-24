package com.zeiyan.security

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import java.time.LocalDate
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import java.util.Locale

enum class FindingSeverity(val rank: Int, val label: String) {
    INFO(0, "INFO"),
    LOW(1, "LOW"),
    MEDIUM(2, "MEDIUM"),
    HIGH(3, "HIGH")
}

data class SecurityFinding(
    val id: String,
    val category: String,
    val severity: FindingSeverity,
    val title: String,
    val explanation: String,
    val evidence: String,
    val recommendation: String
)

data class ScanReport(
    val scannedAt: String,
    val scannedAtIso: String,
    val deviceName: String,
    val androidVersion: String,
    val apiLevel: Int,
    val securityPatch: String,
    val secureLockEnabled: Boolean?,
    val developerOptionsEnabled: Boolean?,
    val adbEnabled: Boolean?,
    val patchAgeDays: Long?,
    val visibleLauncherApps: Int,
    val appsWithGrantedSensitivePermissions: Int,
    val appInventory: List<AppInventoryEntry> = emptyList(),
    val findings: List<SecurityFinding>
)

data class AppInventoryEntry(
    val label: String,
    val packageName: String,
    val versionName: String,
    val installer: String,
    val isSystemApp: Boolean,
    val isDebuggable: Boolean,
    val grantedSensitivePermissions: List<String>,
    val signingCertificateSha256: String
)

object SecurityScanner {
    private const val ENGINE_VERSION = "local-posture-0.1.0"

    private val sensitivePermissions = setOf(
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_PHONE_STATE",
        "android.permission.READ_PHONE_NUMBERS",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO",
        "android.permission.MANAGE_EXTERNAL_STORAGE"
    )

    fun scan(context: Context): ScanReport {
        val findings = mutableListOf<SecurityFinding>()
        val patch = Build.VERSION.SECURITY_PATCH.orEmpty()
        val patchDate = runCatching { LocalDate.parse(patch) }.getOrNull()
        val today = LocalDate.now(ZoneId.systemDefault())
        val patchAge = patchDate?.let { ChronoUnit.DAYS.between(it, today) }

        if (patchDate == null) {
            findings += SecurityFinding(
                id = "system.patch.unknown",
                category = "System",
                severity = FindingSeverity.INFO,
                title = "Tanggal security patch tidak tersedia",
                explanation = "Android tidak memberikan tanggal patch yang dapat dibaca oleh pemeriksaan ini.",
                evidence = "Build.VERSION.SECURITY_PATCH kosong atau formatnya tidak dapat dibaca.",
                recommendation = "Periksa menu Pembaruan sistem di Pengaturan perangkat."
            )
        } else {
            val days = patchAge ?: 0L
            val severity = when {
                days > 365 -> FindingSeverity.HIGH
                days > 180 -> FindingSeverity.MEDIUM
                days > 90 -> FindingSeverity.LOW
                else -> FindingSeverity.INFO
            }
            val explanation = when (severity) {
                FindingSeverity.HIGH -> "Tanggal patch yang dilaporkan Android sudah lebih dari 12 bulan. Perangkat mungkin belum menerima sejumlah perbaikan keamanan setelah tanggal tersebut."
                FindingSeverity.MEDIUM -> "Tanggal patch yang dilaporkan Android sudah lebih dari 6 bulan. Periksa apakah pembaruan keamanan masih tersedia."
                FindingSeverity.LOW -> "Tanggal patch mulai tertinggal. Periksa pembaruan perangkat secara berkala."
                FindingSeverity.INFO -> "Tanggal patch yang dilaporkan Android relatif baru menurut pemeriksaan dasar ini."
            }
            findings += SecurityFinding(
                id = "system.patch.age",
                category = "System",
                severity = severity,
                title = "Usia security patch: " + days + " hari",
                explanation = explanation + " Ini bukan bukti bahwa perangkat terinfeksi malware.",
                evidence = "Android melaporkan patch " + patch + ". Umur dihitung dari tanggal lokal perangkat saat pemindaian.",
                recommendation = "Buka Pengaturan > Pembaruan sistem dan pasang pembaruan resmi yang tersedia dari produsen."
            )
        }

        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val secureLockState = runCatching { keyguard?.isDeviceSecure }.getOrNull()
        when (secureLockState) {
            true -> findings += SecurityFinding(
                id = "device.lock.enabled",
                category = "Device",
                severity = FindingSeverity.INFO,
                title = "Kunci layar perangkat aktif",
                explanation = "Android melaporkan bahwa perangkat memiliki kredensial kunci layar.",
                evidence = "KeyguardManager.isDeviceSecure = true.",
                recommendation = "Pertahankan PIN, sandi, atau pola yang hanya diketahui pemilik perangkat."
            )
            false -> findings += SecurityFinding(
                id = "device.lock.missing",
                category = "Device",
                severity = FindingSeverity.MEDIUM,
                title = "Kunci layar belum terdeteksi",
                explanation = "Android melaporkan bahwa kredensial kunci layar belum dikonfigurasi.",
                evidence = "KeyguardManager.isDeviceSecure = false.",
                recommendation = "Atur PIN atau sandi layar melalui Pengaturan Android."
            )
            null -> findings += SecurityFinding(
                id = "device.lock.unknown",
                category = "Device",
                severity = FindingSeverity.INFO,
                title = "Status kunci layar tidak dapat dikonfirmasi",
                explanation = "Layanan Android tidak memberikan status kunci layar yang dapat dibaca oleh pemeriksaan ini.",
                evidence = "KeyguardManager tidak tersedia atau pembacaan status gagal.",
                recommendation = "Periksa pengaturan kunci layar langsung melalui Pengaturan Android."
            )
        }

        val developerSettings = readGlobalSetting(context, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)
        if (developerSettings == true) {
            findings += SecurityFinding(
                id = "device.developer_options",
                category = "Device",
                severity = FindingSeverity.INFO,
                title = "Developer options aktif",
                explanation = "Opsi pengembang aktif. Ini lazim untuk pengembangan Android dan tidak berarti perangkat berbahaya.",
                evidence = "Settings.Global.DEVELOPMENT_SETTINGS_ENABLED = 1.",
                recommendation = "Matikan opsi pengembang bila tidak sedang digunakan."
            )
        }

        val adbEnabled = readGlobalSetting(context, Settings.Global.ADB_ENABLED)
        if (adbEnabled == true) {
            findings += SecurityFinding(
                id = "device.adb_enabled",
                category = "Device",
                severity = FindingSeverity.LOW,
                title = "USB debugging / ADB aktif",
                explanation = "ADB aktif dapat memberi komputer yang telah diotorisasi kemampuan debugging terhadap perangkat saat terhubung.",
                evidence = "Settings.Global.ADB_ENABLED = 1.",
                recommendation = "Matikan USB debugging bila tidak diperlukan dan cabut otorisasi komputer yang tidak dikenal melalui Opsi pengembang."
            )
        }

        val launcherPackages = getVisibleLauncherPackages(context.packageManager)
        val appInventory = getInstalledAppInventory(context.packageManager)
        val appsWithSensitiveAccess = appInventory.count { it.grantedSensitivePermissions.isNotEmpty() }
        val debuggableThirdParty = appInventory.count { it.isDebuggable && !it.isSystemApp }

        findings += SecurityFinding(
            id = "apps.package_inventory",
            category = "Apps",
            severity = FindingSeverity.INFO,
            title = "Inventaris paket aplikasi",
            explanation = appInventory.size.toString() + " paket terlihat oleh PackageManager. " +
                appsWithSensitiveAccess + " paket memiliki izin sensitif yang diberikan; " +
                debuggableThirdParty + " aplikasi non-sistem ditandai debuggable. " +
                "Angka ini adalah indikator untuk ditinjau, bukan bukti malware.",
            evidence = "PackageManager.getInstalledApplications dengan visibilitas paket yang dideklarasikan; metadata izin, installer, flag aplikasi, dan sertifikat penandatangan dibaca lokal.",
            recommendation = "Tinjau aplikasi yang tidak dikenal, izin yang tidak sesuai fungsi, serta aplikasi debug yang memang tidak kamu gunakan. Jangan menghapus aplikasi sistem hanya berdasarkan satu indikator."
        )

        findings += SecurityFinding(
            id = "scan.scope.limited",
            category = "Coverage",
            severity = FindingSeverity.INFO,
            title = "Cakupan pemindaian masih terbatas",
            explanation = "ZEIYAN memeriksa konfigurasi perangkat dan metadata paket yang terlihat oleh PackageManager. APK yang dipilih pengguna dapat diperiksa secara statis untuk metadata manifest, izin, komponen, dan sertifikat. Versi ini belum menganalisis seluruh perilaku kode, direktori privat aplikasi lain, proses aktif, atau seluruh lalu lintas jaringan.",
            evidence = "Pemeriksaan berjalan lokal melalui API Android dan file yang dipilih pengguna; tidak ada pemantauan tersembunyi atau pengiriman file.",
            recommendation = "Gunakan pemeriksaan keamanan bawaan perangkat dan pembaruan resmi. Jangan menganggap hasil ini sebagai jaminan bahwa tidak ada malware."
        )

        val deviceName = (Build.MANUFACTURER + " " + Build.MODEL).trim()
        val androidVersion = "Android " + Build.VERSION.RELEASE
        val timestamp = DateTimeFormatter.ofPattern("dd MMM yyyy, HH:mm", Locale("id", "ID"))
            .format(java.time.ZonedDateTime.now(ZoneId.systemDefault()))
        val timestampIso = Instant.now().toString()

        return ScanReport(
            scannedAt = timestamp,
            scannedAtIso = timestampIso,
            deviceName = deviceName,
            androidVersion = androidVersion,
            apiLevel = Build.VERSION.SDK_INT,
            securityPatch = patch.ifBlank { "Tidak dilaporkan" },
            secureLockEnabled = secureLockState,
            developerOptionsEnabled = developerSettings,
            adbEnabled = adbEnabled,
            patchAgeDays = patchAge,
            visibleLauncherApps = launcherPackages.size,
            appsWithGrantedSensitivePermissions = appsWithSensitiveAccess,
            appInventory = appInventory,
            findings = findings.sortedByDescending { it.severity.rank }
        )
    }

    @Suppress("DEPRECATION")
    private fun getInstalledAppInventory(packageManager: PackageManager): List<AppInventoryEntry> {
        val applications = if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
        } else {
            packageManager.getInstalledApplications(0)
        }
        return applications.mapNotNull { application ->
            val packageName = application.packageName ?: return@mapNotNull null
            val packageInfo = loadPackageInfoWithPermissions(packageManager, packageName)
                ?: return@mapNotNull null
            val requested = packageInfo.requestedPermissions.orEmpty()
            val flags = packageInfo.requestedPermissionsFlags.orEmpty()
            val granted = requested.indices.filter { index ->
                index < flags.size &&
                    requested[index] in sensitivePermissions &&
                    (flags[index] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
            }.map { requested[it] }.distinct()
            val systemApp = (application.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (application.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            val installer = runCatching {
                if (Build.VERSION.SDK_INT >= 30) {
                    packageManager.getInstallSourceInfo(packageName).installingPackageName
                } else {
                    packageManager.getInstallerPackageName(packageName)
                }
            }.getOrNull() ?: "Tidak diketahui"
            val certHash = runCatching {
                if (Build.VERSION.SDK_INT >= 28) {
                    packageInfo.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()?.let { bytes ->
                        java.security.MessageDigest.getInstance("SHA-256")
                            .digest(bytes).joinToString("") { "%02x".format(it) }
                    }
                } else null
            }.getOrNull() ?: "Tidak tersedia"
            AppInventoryEntry(
                label = runCatching { packageManager.getApplicationLabel(application).toString() }
                    .getOrDefault(packageName),
                packageName = packageName,
                versionName = packageInfo.versionName ?: "Tidak tersedia",
                installer = installer,
                isSystemApp = systemApp,
                isDebuggable = (application.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
                grantedSensitivePermissions = granted,
                signingCertificateSha256 = certHash
            )
        }.sortedBy { it.label.lowercase(Locale.ROOT) }
    }

    private fun readGlobalSetting(context: Context, key: String): Boolean? {
        return try {
            Settings.Global.getInt(context.contentResolver, key, 0) == 1
        } catch (_: Exception) {
            null
        }
    }

    @Suppress("DEPRECATION")
    private fun getVisibleLauncherPackages(packageManager: PackageManager): List<String> {
        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = if (Build.VERSION.SDK_INT >= 33) {
            packageManager.queryIntentActivities(
                launcherIntent,
                PackageManager.ResolveInfoFlags.of(0L)
            )
        } else {
            packageManager.queryIntentActivities(launcherIntent, 0)
        }
        return resolved.mapNotNull { it.activityInfo?.packageName }.distinct()
    }

    @Suppress("DEPRECATION")
    private fun loadPackageInfoWithPermissions(
        packageManager: PackageManager,
        packageName: String
    ): PackageInfo? {
        return try {
            if (Build.VERSION.SDK_INT >= 33) {
                packageManager.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
                )
            } else {
                packageManager.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
            }
        } catch (_: PackageManager.NameNotFoundException) {
            null
        } catch (_: SecurityException) {
            null
        }
    }

    private fun hasGrantedSensitivePermission(packageInfo: PackageInfo): Boolean {
        val requested = packageInfo.requestedPermissions ?: return false
        val flags = packageInfo.requestedPermissionsFlags ?: return false
        return requested.indices.any { index ->
            index < flags.size &&
                requested[index] in sensitivePermissions &&
                (flags[index] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
        }
    }
}
