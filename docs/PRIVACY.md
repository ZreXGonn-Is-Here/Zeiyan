# ZEIYAN Privacy Model

## Android client

The Android app runs device-posture checks and file hashing locally.

- Local scan reports are not uploaded automatically.
- The app does not collect messages, photos, contacts, passwords, or unrelated personal content.
- The local text report is shared only after the user taps the share button and chooses a destination.
- App visibility remains limited to applications matching the launcher query in the manifest.
- Internet access is used only for the user-initiated backend enrollment, revocation, and source-code analysis features.

## Server enrollment

The user enters a one-time enrollment code issued by the server administrator. The server returns a bearer token once. The Android client encrypts that token using an Android Keystore AES-GCM key; it is not hardcoded in the APK. The device label and one-time code are sent to the configured server during enrollment. Users can revoke the token from the server settings screen.

The default server address is localhost for a server running on the same Android device in Termux. Remote server addresses must use HTTPS. HTTP cleartext is permitted only for the localhost domain in the Android network security configuration.

## Source-text analysis consent

For source analysis, the user must:

1. Select a supported source-text file through Android's document picker.
2. Review the selected filename and size.
3. Check the separate consent box explaining that the source text will be sent to the configured server.
4. Tap the explicit analysis button.

Supported extensions are .java, .kt, .js, .ts, .smali, and .xml; the maximum source size is 48 KiB. The server applies static text-pattern rules, does not execute the source, and does not write source text into the report store. The response contains a digest and normalized indicator descriptions, not matched source lines. The app clears its in-memory selection after a successful analysis.

Users should remove API keys, passwords, access tokens, private keys, and personal information before uploading. The server rejects a small set of obvious embedded-secret patterns, but this check is not exhaustive.

## Backend report API

The server also has authenticated endpoints for normalized Android posture reports. Reports require explicit consent, contain only allowlisted device facts and concise findings, and expire after seven days. Devices can list and delete their own reports and revoke their tokens. The Android app does not currently send its local posture report through these endpoints.

## Backend prototype limitations

The prototype stores reports and token digests in a local JSON file. It is single-process, has no encryption-at-rest layer for the report store, and must remain bound to localhost during development. It is not approved for public deployment. Do not use a public HTTP endpoint.

## Future static analysis and AI

APK/binary parsing, decompilation, curated threat-intelligence lookups, and online AI are not implemented. Any future APK feature must be restricted to files deliberately selected by the user and processed in an isolated worker that never executes samples. An AI service should receive normalized findings and bounded excerpts, not unrestricted device access or unrelated personal data.

## Secrets and transparency

Never commit API keys, access tokens, passwords, signing keys, enrollment codes, or private keystores. Provider credentials belong on a protected backend, not in Android source code or a downloadable APK.

Every permission and data transfer must have a plain-language explanation before it happens. Users must be able to understand what ZEIYAN can and cannot inspect.
