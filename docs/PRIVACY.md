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

The backend accepts normalized scan reports and, through a separate consent-gated endpoint, up to 48 KiB of source-code text deliberately submitted by the user for static rule analysis. Source text is processed in memory and is not saved in the report store. The backend does not accept APK binaries, source archives, raw files, file paths, serial numbers, messages, photos, contacts, passwords, or network captures. Users should remove embedded credentials and personal information before sending text. Reports expire after seven days. Enrolled devices can list and delete their own reports and revoke their own device token.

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

The current source-text analyzer is a limited prototype: it scans only text deliberately submitted by the user, does not execute code, and does not save the source text. APK/binary analysis is not implemented. Any future APK/source archive feature must be limited to user-selected files and separately consented to; samples must be parsed in an isolated worker and never executed. The AI service should receive normalized findings and bounded excerpts, not unrestricted device access or raw personal data.

## Secrets

Never commit API keys, access tokens, passwords, signing keys, enrollment codes, or private keystores. Provider credentials belong on a protected backend, not in Android source code or a downloadable APK.

## Transparency

Every permission and data transfer must have a plain-language explanation before it happens. A user must be able to understand what ZEIYAN can and cannot inspect.
