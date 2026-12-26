plugins {
    id("com.android.application")
}

android {
    namespace = "com.zeiyan.security"
    compileSdk = 36
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "com.zeiyan.security"
        minSdk = 26
        targetSdk = 36
        versionCode = 7
        versionName = "0.3.4-dev"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
        release {
            isMinifyEnabled = false
        }
    }
}


// Fail the APK build when assistant-facing feature routes drift from real app UI.
val verifyZeiyanFeatureRegistry by tasks.registering {
    group = "verification"
    description = "Validates registered ZEIYAN features against real Android source and manifest."

    doLast {
        val packagePath = "src/main/java/com/zeiyan/security/"
        val registryFile = file(packagePath + "FeatureIntelligenceEngine.kt")
        val registryText = registryFile.readText()
        val ids = Regex("""id\s*=\s*"([^"]+)"""").findAll(registryText)
            .map { it.groupValues[1] }.toList()

        val expected = mapOf(
            "local_security_scan" to listOf("MainActivity.kt" to "JALANKAN PEMERIKSAAN LOKAL"),
            "file_hash_and_apk_static_analysis" to listOf(
                "MainActivity.kt" to "PERIKSA FILE / ANALISIS APK",
                "FileInspectorActivity.kt" to "PILIH FILE / APK"
            ),
            "apk_result_to_dashboard" to listOf("FileInspectorActivity.kt" to "KIRIM HASIL KE DASHBOARD"),
            "permission_and_app_settings" to listOf(
                "MainActivity.kt" to "PUSAT PERIZINAN & AKSES",
                "MainActivity.kt" to "BUKA PUSAT PERIZINAN",
                "PermissionCenterActivity.kt" to "PILIH FOLDER UNTUK DIPERIKSA"
            ),
            "server_enrollment" to listOf(
                "MainActivity.kt" to "PENGATURAN SERVER",
                "ServerSettingsActivity.kt" to "COBA HUBUNGKAN LAYANAN ONLINE",
                "ServerSettingsActivity.kt" to "CABUT AKSES ONLINE"
            ),
            "source_code_analysis" to listOf(
                "MainActivity.kt" to "ANALISIS KODE TERPILIH",
                "SourceCodeAnalyzerActivity.kt" to "PILIH FILE KODE",
                "SourceCodeAnalyzerActivity.kt" to "KIRIM & ANALISIS"
            ),
            "share_scan_report" to listOf("MainActivity.kt" to "BAGIKAN LAPORAN TEKS"),
            "server_report_analysis" to listOf(
                "MainActivity.kt" to "KIRIM RINGKASAN KE SERVER",
                "MainActivity.kt" to "Saya setuju mengirim ringkasan pemeriksaan ini ke server ZEIYAN."
            ),
            "offline_assistant" to listOf(
                "MainActivity.kt" to "ZEIYAN ASSISTANT",
                "MainActivity.kt" to "Buka asisten ZEIYAN",
                "MainActivity.kt" to "Tanya kondisi perangkat..."
            ),
            "online_ai_chat" to listOf("MainActivity.kt" to "HUBUNGKAN + IZINKAN CHAT AI ONLINE"),
            "adaptive_follow_up_plan" to listOf(
                "AdaptiveScanPlanner.kt" to "data class AdaptiveScanPlan",
                "MainActivity.kt" to "runAdaptiveAction(task.action)"
            )
        )

        val errors = mutableListOf<String>()
        if (ids.size != ids.toSet().size) errors += "Feature IDs tidak unik."
        val missingIds = expected.keys - ids.toSet()
        val unexpectedIds = ids.toSet() - expected.keys
        if (missingIds.isNotEmpty()) errors += "ID registry hilang: ${missingIds.joinToString()}"
        if (unexpectedIds.isNotEmpty()) errors += "ID belum memiliki validasi UI: ${unexpectedIds.joinToString()}"

        expected.forEach { (id, checks) ->
            if (id !in ids) return@forEach
            checks.forEach { (sourceName, token) ->
                val source = file(packagePath + sourceName)
                if (!source.exists()) {
                    errors += "$id: file sumber tidak ditemukan: $sourceName"
                } else if (!source.readText().contains(token)) {
                    errors += "$id: label/route '$token' tidak ditemukan di $sourceName"
                }
            }
        }

        val navigationBlock = registryText.substringAfter("fun answerNavigation").substringBefore("fun buildContext")
        listOf("apk", "kode", "izin", "server", "bagikan", "ai online", "asisten", "planner", "scan", "fitur apa").forEach { keyword ->
            if (!navigationBlock.contains(keyword, ignoreCase = true)) {
                errors += "Panduan navigasi tidak memiliki pemetaan kata kunci: $keyword"
            }
        }

        val manifest = file("src/main/AndroidManifest.xml").readText()
        listOf("FileInspectorActivity", "ServerSettingsActivity", "SourceCodeAnalyzerActivity", "PermissionCenterActivity").forEach { activity ->
            if (!manifest.contains(".$activity")) errors += "Activity $activity belum terdaftar di AndroidManifest.xml"
        }

        val mainUi = file(packagePath + "MainActivity.kt").readText()
        listOf(
            "class ScanRingView",
            "class LoadingDotsView",
            "isLoading = true",
            "setAssistantOnlineConsent",
            "HUBUNGKAN + IZINKAN CHAT AI ONLINE"
        ).forEach { token ->
            if (!mainUi.contains(token)) errors += "UI upgrade belum lengkap: '$token' tidak ditemukan."
        }

        val backendSource = file(packagePath + "BackendSession.kt")
        if (!backendSource.exists()) {
            errors += "BackendSession.kt tidak ditemukan."
        } else {
            val backendText = backendSource.readText()
            if (!backendText.contains("https://zeiyan-api.zoldiakmolin.workers.dev")) {
                errors += "Alamat API Cloudflare Worker belum menjadi alamat bawaan Android."
            }
            if (!backendText.contains("/v1/chat") || !backendText.contains("privacyNoticeVersion")) {
                errors += "Kontrak chat online Android belum terdeteksi."
            }
        }

        if (errors.isNotEmpty()) {
            throw GradleException("ZEIYAN feature registry validation gagal:\n- " + errors.joinToString("\n- "))
        }
        logger.lifecycle("ZEIYAN feature registry valid: ${ids.size} fitur, route UI dan activity cocok.")
    }
}

tasks.named("preBuild").configure {
    dependsOn(verifyZeiyanFeatureRegistry)
}
