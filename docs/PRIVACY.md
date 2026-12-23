# ZEIYAN Privacy Model

## Current Android preview

The Android app performs its current device checks locally.

- No scan telemetry is uploaded by the Android preview.
- No messages, photos, contacts, passwords, or unrelated personal content are collected.
- A report is shared only after the user taps the share button and chooses a destination.
- App visibility is limited to applications matching the launcher query in the manifest.

## Backend prototype (separate, not yet connected to Android)

The Node.js prototype supports one-time enrollment and normalized scan-report storage. It does not currently receive data from the Android app automatically.

Before a report is accepted, the API requires an explicit consent field and a specific privacy-notice version. It accepts only allowlisted Android posture facts and concise findings. It rejects unknown fields.

The backend does not accept APKs, source-code archives, raw files, file paths, serial numbers, messages, photos, contacts, passwords, or network captures. Reports expire after seven days. Enrolled devices can list and delete their own reports and revoke their own device token.

The prototype stores reports in a local JSON file. It is single-process, has no encryption-at-rest layer, and must remain bound to localhost during development. This is not an approved public deployment.

## Before connecting Android to the backend

The Android UI must show, before upload:

1. The exact fields that will be sent.
2. The destination server and purpose.
3. That local-only scanning remains available.
4. The retention period and report deletion controls.
5. How to revoke the device token.
6. Whether a separate opt-in is requested for collective intelligence.

No data should be sent in the background without the user's deliberate action.

## Future static analysis and AI

APK/source analysis must be limited to files deliberately selected by the user and separately consented to. Samples must be parsed in an isolated worker and never executed. The AI service should receive normalized findings and bounded excerpts, not unrestricted device access or raw personal data.

## Secrets

Never commit API keys, access tokens, passwords, signing keys, enrollment codes, or private keystores. Provider credentials belong on a protected backend, not in Android source code or a downloadable APK.

## Transparency

Every permission and data transfer must have a plain-language explanation before it happens. A user must be able to understand what ZEIYAN can and cannot inspect.
