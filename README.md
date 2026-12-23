# ZEIYAN

**AI-Powered Android Device Security Intelligence**

ZEIYAN is a defensive Android security project focused on helping users understand device risks, investigate suspicious indicators, and take safe, informed actions.

## Project goals

- Detect a broad range of Android security risks that are accessible through documented Android APIs and user-granted permissions.
- Explain findings with evidence, severity, confidence, and clear next steps.
- Provide an in-app AI Companion that explains device status without causing unnecessary panic.
- Support on-demand and scheduled checks where Android permits them.
- Keep collection transparent, minimal, consent-based, and auditable.

## Planned detection areas

- Potentially malicious applications and known threat indicators.
- Risky permissions, special access, and security-sensitive settings.
- Suspicious app behavior observable through permitted APIs.
- Network risk indicators from authorized, privacy-preserving checks.
- Android version, security patch level, and known vulnerability exposure.
- Phishing and unsafe-link indicators when the user submits or explicitly checks a URL.
- Risky files in locations the app is allowed to inspect.
- Privacy and configuration risks.

> **Important limitation:** Android's app sandbox and permission model prevent an ordinary app from inspecting everything on a device. ZEIYAN will report only what it can actually observe, distinguish confirmed evidence from suspicion, and never claim that a device is completely safe or infected without sufficient evidence.

## Architecture (planned)

- `android-agent/` — Kotlin Android app and local security checks.
- `backend/` — authenticated API, event ingestion, and safe response orchestration.
- `ai-scanner/` — deterministic rules, threat-indicator matching, and explainable analysis.
- `dashboard/` — web-based security overview.
- `docs/` — architecture, privacy, threat model, and development notes.
- `.github/workflows/` — automated Android build workflow.

## Safety and privacy principles

1. Explicit user consent and clear permission explanations.
2. Data minimization; do not collect personal content unnecessarily.
3. No stealth monitoring, permission bypasses, or unauthorized access.
4. Findings must include evidence and uncertainty.
5. AI may explain findings, but deterministic checks and validated policies control security decisions.
6. Remediation must be user-approved, safe, and reversible wherever possible.

## Development status

Early project scaffold. Components are planned and are not yet implemented. Do not treat this repository as a functioning antivirus or device-protection product.

## License

Not selected yet.
