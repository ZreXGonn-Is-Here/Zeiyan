# ZEIYAN

**AI-Powered Android Device Security Intelligence**

ZEIYAN is a defensive Android security project intended to help users understand device risks, inspect evidence, and take safe actions without unnecessary panic.

## What is implemented now?

The current Android preview is **ZEIYAN 0.2.0-dev**. It performs local device-posture checks and user-selected file hashing:

- Android security patch date and approximate age.
- Whether Android reports a secure screen lock.
- Developer options and ADB status where readable.
- A limited inventory of apps visible through the Android launcher query.
- Granted sensitive permissions in those visible app packages.
- Explainable findings and a user-triggered text report.
- User-selected file metadata and SHA-256 inspection through Android's document picker (up to 100 MiB per file).
- An offline, rule-based Companion that explains selected findings.

The Android app does not upload scan data. Its manifest does not request Internet access.

## Backend prototype

A first Node.js API scaffold now lives in `server/`. It currently provides a health endpoint, security headers, a small JSON request limit, and basic rate limiting. The analysis endpoint intentionally returns HTTP 501: there is no device enrollment, file upload, database, telemetry collection, or AI provider connection yet.

See [System Architecture](docs/ARCHITECTURE.md) and [server setup](server/README.md). Do not expose this prototype publicly.

## Important detection limits

ZEIYAN is not a full antivirus scanner. It does not inspect every installed package, private app directories of other apps, running processes, or all network traffic. File inspection currently calculates SHA-256 only; it does not compare hashes against a threat database and cannot issue a malware verdict.

Android's sandbox and package-visibility rules limit what an ordinary app can inspect. A sensitive permission is not proof that an app is malicious, and no findings do not prove that a device is malware-free.

See [Detection Coverage](docs/DETECTION-COVERAGE.md) for the exact current scope.

## Build and install the APK

The repository includes a GitHub Actions workflow named **ZEIYAN Android APK**.

1. Open the repository's **Actions** tab.
2. Select **ZEIYAN Android APK**.
3. Open the latest run and wait for **Success**.
4. Download the **zeiyan-debug-apk** artifact.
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
- GitHub Actions for debug APK builds.

## Repository structure

- `android-agent/` — Android app and local checks.
- `server/` — Node.js API prototype.
- `.github/workflows/` — CI workflow that creates a debug APK.
- `docs/` — architecture, scope, build instructions, privacy, and roadmap.

## Planned work

1. Signed threat-indicator feeds with provenance and hash matching.
2. Authenticated device enrollment and explicit opt-in data transfer.
3. Safe static-analysis worker for user-selected samples.
4. Online AI Companion with API keys kept on the backend.
5. Privacy-preserving, opt-in collective intelligence.
6. Broader defensive checks using documented Android APIs.

See [docs/ROADMAP.md](docs/ROADMAP.md).

## Privacy and safety principles

1. Explicit consent and clear permission explanations.
2. Data minimization and local-first checks.
3. No stealth monitoring or permission bypasses.
4. Evidence and uncertainty shown with each finding.
5. AI explanations do not independently authorize security actions.
6. Remediation should be user-approved and reversible.

See [docs/PRIVACY.md](docs/PRIVACY.md).

## Development status

Early preview. Android debug builds are for testing and are not release-signed production packages. The backend is a local prototype and is not ready for public deployment.
