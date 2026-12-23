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

## 0.4 — Backend and online Companion

- [ ] Create authenticated device enrollment.
- [ ] Add minimal telemetry ingestion with explicit opt-in.
- [ ] Add rate-limited AI explanation API.
- [ ] Keep provider API keys on the server, never inside the APK.
- [ ] Pass only selected findings and device facts to the chat context.
- [ ] Clearly label offline fallback and online AI availability.

## 0.5 — Wider defensive coverage

- [ ] Evaluate Android-supported network protection options and their consent requirements.
- [ ] Add URL checks only when the user submits a URL or explicitly enables a documented feature.
- [ ] Add configuration checks where public APIs provide reliable evidence.
- [ ] Add a dashboard after authentication, authorization, and retention controls are ready.

## Release readiness

- [ ] Privacy policy and data-retention explanation.
- [ ] Threat model and abuse review.
- [ ] Security review of backend authentication and device enrollment.
- [ ] Release signing via protected CI secrets.
- [ ] Dependency and build provenance review.
- [ ] Test APK on different Android versions and manufacturers.
