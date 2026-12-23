# ZEIYAN System Architecture

## Goal

ZEIYAN combines local Android checks, a consent-gated analysis service, curated threat intelligence, and an AI explanation layer. It is a security triage assistant, not a promise to detect every threat.

## Data flow

1. Android performs checks using documented APIs. A user explicitly selects a file or APK when content inspection is eventually enabled.
2. A consent screen previews exact fields and destination before upload. Local-only checks remain available.
3. The API authenticates enrolled devices using one-time enrollment codes and bearer tokens. Tokens are stored server-side as SHA-256 digests.
4. The API validates a versioned, allowlisted report schema and stores only normalized Android facts and concise findings.
5. Deterministic analysis will check hashes, signing-certificate metadata, package metadata, and curated indicators with provenance, timestamps, expiry, and confidence.
6. Static-analysis workers may inspect user-submitted APKs or source archives only after explicit opt-in. Samples are untrusted: never execute them. Use file-size limits, type validation, isolated processing, timeouts, and automatic deletion.
7. The AI analyst will receive normalized findings and bounded excerpts, not unrestricted device access. It will explain evidence, uncertainty, and safe next steps. AI must never be the sole basis for a malware verdict or destructive action.
8. Android will present evidence, severity, confidence, data sent, and user-controlled remediation.

## Implemented backend foundation

- One-time enrollment code issuance via a local admin CLI.
- One-time enrollment endpoint that returns a device bearer token.
- Server stores only SHA-256 token/code digests.
- Authenticated report create/list/read/delete endpoints scoped to the enrolled device.
- Device token revocation.
- Explicit-consent and strict report-field validation.
- Seven-day report retention and per-device report cap.
- Health endpoint, security headers, request-size limit, and rate limits.

The prototype uses a local JSON store and is single-process only. It is not production-ready and is not yet connected to the Android app. The deterministic analysis is a small rule set, not AI and not a malware verdict.

## Three analysis layers

- Static analysis: currently includes heuristic scanning of user-submitted source text and normalized posture metadata. APK binary parsing, manifest extraction, package/signing analysis, and full code decompilation are future work.
- Threat intelligence: versioned indicators with provenance, confidence, first-seen/last-seen, expiry, and false-positive review.
- AI reasoning: correlate deterministic findings, explain implications, identify missing evidence, and answer questions calmly.

## Collective intelligence

An optional contribution flow may share only minimized indicators, such as a file hash and normalized detection metadata. It must not silently upload personal files, file paths, account identifiers, messages, photos, contacts, or raw device reports. Require separate opt-in, strip identifiers, document retention, and provide deletion and withdrawal paths. Aggregate low-volume reports before publishing shared indicators and review false positives.

## Trust boundaries

- Android sandbox: ZEIYAN cannot inspect arbitrary private app data or all network traffic.
- Server: receives only fields the user approved and the client is permitted to read.
- Samples: always untrusted; parse statically, never execute.
- AI: probabilistic and untrusted. Validate output against a schema and keep recommendations non-destructive.

## Production prerequisites

Before public deployment: HTTPS/TLS, durable transactional database, real account/device lifecycle controls, short-lived scoped tokens, encryption-at-rest strategy, secrets manager, minimized request logging, retention/deletion jobs, abuse monitoring, dependency scanning, backup policy, privacy notice, and independent security review. Never put AI provider API keys in the Android app.
