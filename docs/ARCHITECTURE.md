# ZEIYAN System Architecture

## Goal

ZEIYAN combines local Android checks, a consent-gated analysis service, curated threat intelligence, and an AI explanation layer. It is a security triage assistant, not a promise to detect every threat.

## Data flow

1. Android performs checks using documented APIs. A user explicitly selects a file or APK when content inspection is needed.
2. A consent screen previews the exact fields and destination before upload. Local-only checks remain available.
3. The API gateway authenticates an enrolled client, validates schemas and size, rate-limits requests, and rejects unknown fields.
4. Deterministic analysis checks hashes, signing-certificate metadata, package metadata, and curated indicators with provenance, timestamps, expiry, and confidence.
5. Static-analysis workers may inspect user-submitted APKs or source archives only after explicit opt-in. Samples are untrusted: never execute them. Use file-size limits, type validation, isolated processing, timeouts, and automatic deletion.
6. The AI analyst receives normalized findings and bounded excerpts, not unrestricted device access. It explains evidence, uncertainty, and safe next steps. AI is never the sole basis for a malware verdict or destructive action.
7. Android presents evidence, severity, confidence, data sent, and user-controlled remediation.

## Three analysis layers

- Static analysis: metadata, manifest permissions, package/signing information, hashes, and safe parsing of user-selected APK/source files.
- Threat intelligence: versioned indicators with provenance, confidence, first-seen/last-seen, expiry, and false-positive review.
- AI reasoning: correlate deterministic findings, explain implications, identify missing evidence, and answer questions calmly.

## Collective intelligence

An optional contribution flow may share only minimized indicators, such as a file hash and normalized detection metadata. It must not silently upload personal files, file paths, account identifiers, messages, photos, contacts, or raw device reports. Require separate opt-in, strip identifiers, document retention, and provide deletion and withdrawal paths. Aggregate low-volume reports before publishing shared indicators and review false positives.

## Initial API contract

- GET /health: service liveness only; contains no personal data.
- Future authenticated endpoints must use versioned JSON schemas, explicit consent, request-size limits, rate limits, and audit-safe event IDs.
- Do not accept arbitrary APK/code uploads in the initial API scaffold. Uploads require a separately reviewed isolated worker and retention policy.

## Trust boundaries

- Android sandbox: ZEIYAN cannot inspect arbitrary private app data or all network traffic.
- Server: receives only fields the user approved and the client is permitted to read.
- Samples: always untrusted; parse statically, never execute.
- AI: probabilistic and untrusted. Validate output against a schema and keep recommendations non-destructive.

## Deployment prerequisites

Before public deployment: TLS, real account/device enrollment, short-lived scoped tokens, persistent database, secrets manager, minimized request logging, retention/deletion jobs, abuse monitoring, dependency scanning, backup policy, privacy notice, and independent security review. Never put API keys in the Android app.
