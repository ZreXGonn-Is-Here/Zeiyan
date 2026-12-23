# ZEIYAN

**AI-Powered Android Device Security Intelligence**

ZEIYAN is a defensive Android security project intended to help users understand device risks, inspect evidence, and take safe actions without unnecessary panic.

## Current Android app

The Android preview is **ZEIYAN 0.3.0-dev**. It includes:

- Android security patch date and approximate age.
- Secure screen-lock, developer-options, and ADB posture checks.
- A limited inventory of launcher-visible apps and granted sensitive permissions.
- Explainable local findings and user-triggered text report sharing.
- User-selected file metadata and SHA-256 inspection (up to 100 MiB); hash-only results are not malware verdicts.
- Offline, rule-based Companion.
- Server settings and one-time device enrollment.
- Android Keystore-encrypted storage for the device bearer token.
- User-selected source-text analysis for .java, .kt, .js, .ts, .smali, and .xml files, up to 48 KiB.

The local device scan and file hash inspection remain on the phone. The app does not upload scan reports automatically. Source text is sent only after the user selects a supported file, checks the consent box, and taps KIRIM & ANALISIS. The source is processed by the server's limited static rules and is not saved in its report store. The app does not run the submitted code.

## Backend prototype

A Node.js API supports one-time enrollment, hashed bearer-token storage, consent-gated normalized scan reports, device-scoped report management, token revocation, seven-day report retention, deterministic posture analysis, and static source-text analysis.

The Android client can enroll and submit selected source text. The backend remains a **single-process local prototype** using a JSON file; it is not ready for public deployment. No APK/binary upload, decompilation, threat-intelligence verdict, or remote AI is enabled. The analyzer can miss obfuscated or unfamiliar behavior and its indicators are not proof of malware.

- [Backend setup and API](server/README.md)
- [System architecture](docs/ARCHITECTURE.md)
- [Privacy model](docs/PRIVACY.md)
- [Detection coverage](docs/DETECTION-COVERAGE.md)
- [Roadmap](docs/ROADMAP.md)

## Important detection limits

ZEIYAN is not a full antivirus scanner. It cannot inspect every installed package, private app directories belonging to other apps, all running processes, or all device network traffic. Its source analyzer uses text patterns, not a full compiler or decompiler. A sensitive permission or API reference is not proof that an app is malicious, and no findings do not prove that a device is malware-free.

Android's sandbox and package-visibility rules limit what an ordinary app can inspect.

## Build and install the APK

The repository includes a GitHub Actions workflow named **ZEIYAN Android APK**.

1. Open the repository's Actions tab.
2. Select ZEIYAN Android APK.
3. Open the latest run and wait for Success.
4. Download the zeiyan-debug-apk artifact.
5. Extract the ZIP and install the APK on an Android device.

The workflow runs on pushes to main/master and can also be started manually. Artifacts are retained for 14 days.

Full instructions: [docs/BUILD-AND-INSTALL.md](docs/BUILD-AND-INSTALL.md).

## Build stack

- Kotlin Android application.
- Android Gradle Plugin 9.5.0.
- Gradle 9.6.0.
- JDK 17.
- Compile SDK 36, target SDK 36, minimum SDK 26.
- Node.js backend prototype.
- GitHub Actions for Android builds and backend checks.

## Repository structure

- android-agent/ — Android app and local checks.
- server/ — Node.js API, static rules, and validation tests.
- .github/workflows/ — Android APK build and backend checks.
- docs/ — architecture, scope, build instructions, privacy, and roadmap.

## Privacy and safety principles

1. Explicit consent and clear permission explanations.
2. Data minimization and local-first checks.
3. No stealth monitoring or permission bypasses.
4. Evidence and uncertainty shown with each finding.
5. AI explanations do not independently authorize security actions.
6. Remediation should be user-approved and reversible.

## Development status

Early preview. Android debug builds are for testing and are not release-signed production packages. The backend is a local prototype and is not a public production service.
