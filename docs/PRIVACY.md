# ZEIYAN Privacy Model

## ZEIYAN 0.1

The current Android preview performs its checks locally.

- No Internet permission is declared in the manifest.
- No account or device enrollment is present.
- No scan telemetry is uploaded.
- No messages, photos, contacts, passwords, or unrelated personal content are collected.
- A report is shared only after the user taps the share button and chooses a destination.
- App visibility is limited to applications matching the launcher query in the manifest.

## Future online features

Before online scanning or AI chat is enabled, the project must document:

1. Exact data fields sent from the device.
2. Why each field is needed.
3. Whether the user can use the feature without upload.
4. Retention period and deletion path.
5. Encryption in transit and at rest.
6. Device authentication and API authorization.
7. Abuse prevention, rate limits, and audit logs.
8. AI provider and data-processing behavior.

## Secrets

Never commit API keys, access tokens, passwords, signing keys, or private keystores. Provider credentials belong on a protected backend, not in Android source code or a downloadable APK.

## Transparency

Every permission and data transfer must have a plain-language explanation before it happens. A user must be able to understand what ZEIYAN can and cannot inspect.
