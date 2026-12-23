# ZEIYAN Roadmap

## 0.1.0 — Local posture preview

- [x] Android Kotlin app shell.
- [x] Local security patch check.
- [x] Screen-lock status check.
- [x] Developer options and ADB status check.
- [x] Launcher-app metadata and granted sensitive permission overview.
- [x] Explainable findings and text report sharing.
- [x] Offline rule-based Companion preview.
- [x] GitHub Actions debug APK workflow.

## 0.2 — Safer local inspection

- [x] Add user-selected file inspection through Android Storage Access Framework.
- [x] Calculate SHA-256 for user-selected files (100 MiB limit).
- [x] Clearly separate file metadata, hash calculation, and malware verdicts: hash-only results are not labeled safe or malicious.
- [ ] Add local scan history with user-controlled deletion.
- [ ] Add tests for severity thresholds and report formatting.
- [ ] Review Android version behavior on multiple device vendors.

## 0.3 — Threat intelligence

- [ ] Define signed, versioned indicator feeds.
- [ ] Add vetted hash/domain/certificate indicators with provenance and update timestamps.
- [ ] Add cache expiry and rollback protection.
- [ ] Keep false-positive reporting and review process.
- [ ] Avoid treating a single weak indicator as confirmed malware.

## 0.4 — Backend foundation

- [x] Document client/server trust boundaries and analysis pipeline.
- [x] Add Node.js API prototype with security headers, request-size limit, and rate limiting.
- [x] Add one-time enrollment code issuance and device enrollment.
- [x] Store device access tokens as SHA-256 digests and support token revocation.
- [x] Add authenticated, device-scoped report create/list/read/delete endpoints.
- [x] Require explicit consent and validate a strict versioned report schema.
- [x] Add seven-day report expiry and a per-device report cap.\n- [x] Add deterministic posture analysis and explainable advisory scoring.\n- [x] Add unit tests for the deterministic analysis rules.
- [x] Add backend validation tests and CI checks.
- [ ] Replace local JSON prototype store with a production transactional database.
- [ ] Add HTTPS deployment, managed secrets, and operational monitoring.
- [ ] Connect Android upload UI only after showing the exact data-transfer consent screen.

## 0.5 — Static analysis and AI Companion

- [x] Add a small consent-gated static source-text analyzer that never executes or retains submitted source.\n- [ ] Add an isolated, non-executing static-analysis worker for user-selected APK binaries/source archives.
- [ ] Add curated hash, certificate, and domain intelligence with provenance.
- [ ] Add rate-limited AI explanation API using normalized findings only.
- [ ] Pass only user-approved findings and device facts to AI context.
- [ ] Validate AI output and prevent AI from triggering destructive actions.
- [ ] Clearly label offline fallback and online AI availability.

## 0.6 — Collective intelligence and wider coverage

- [ ] Add separate opt-in contribution of minimized indicators.
- [ ] Add false-positive review and indicator withdrawal.
- [ ] Evaluate Android-supported network protection options and consent requirements.
- [ ] Add URL checks only when the user submits a URL or explicitly enables a documented feature.
- [ ] Add a dashboard after authentication, authorization, and retention controls are ready.

## Release readiness

- [ ] Privacy policy and data-retention explanation.
- [ ] Threat model and abuse review.
- [ ] Security review of backend authentication and device enrollment.
- [ ] Release signing via protected CI secrets.
- [ ] Dependency and build provenance review.
- [ ] Test APK on different Android versions and manufacturers.
