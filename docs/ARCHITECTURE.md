# ZEIYAN Architecture (Initial Plan)

## 1. Android application

The Android app is the user-facing security agent.

Responsibilities:
- Show device security overview and scan history.
- Run local checks using documented Android APIs.
- Request permissions only when a feature needs them.
- Explain what each permission enables.
- Send only minimized, consented findings to the backend.
- Host Zeiyan Companion, the context-aware help chat.

The app must respect Android's application sandbox. It must not attempt to inspect other apps' private data or bypass operating-system protections.

## 2. Detection pipeline

Use layered detection rather than relying on a generative model alone:

1. **Inventory checks** — installed-app metadata available to the app, package reputation indicators where permitted, and app installation/source signals where available.
2. **Configuration checks** — Android version, patch level, enabled security settings, and user-visible special-access settings where accessible.
3. **Indicator checks** — locally maintained or server-delivered hashes, domains, certificates, and other vetted indicators.
4. **Behavior signals** — only signals exposed through approved APIs, explicit user reports, or an authorized device-management deployment.
5. **Correlation** — combine independent signals, avoid treating one weak signal as proof.
6. **Explanation** — produce evidence, severity, confidence, limitations, and safe next steps.

## 3. Finding model

Every finding should contain:
- Stable finding ID and timestamp.
- Category and severity.
- Evidence and the source API/check.
- Confidence and known limitations.
- Affected component, when known.
- Recommended user-approved next step.
- Scanner/rule version.

Suggested severity values: `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.

## 4. Backend

Planned services:
- Authenticated device enrollment.
- API for receiving consented scan findings.
- Storage with retention limits.
- Threat-indicator and rule distribution.
- Audit trail for security-related actions.
- Optional AI explanation service.

Never send passwords, private messages, photos, or unrelated personal content as scan telemetry.

## 5. Zeiyan Companion

The chat assistant may explain:
- What a finding means.
- Why a permission or configuration matters.
- What evidence was actually collected.
- What the user can safely do next.

The assistant must not invent scan results. If the app lacks the required data, it must say so.

## 6. Response and remediation

- No destructive action based only on AI-generated text.
- Prefer reversible, OS-supported actions.
- Explain the impact before asking for confirmation.
- Require user confirmation for consequential changes.
- Record an audit event for actions taken.

## 7. Privacy and threat model

Assume the device may contain sensitive personal information. Minimize collection, encrypt data in transit, protect credentials, restrict backend access, and define retention/deletion behavior before enabling telemetry.

## 8. Platform limitations

An ordinary Android app cannot provide unrestricted visibility into the operating system or other apps. Some checks vary by Android version, target SDK, distribution policy, and user-granted access. ZEIYAN must clearly label unavailable checks and never advertise universal detection.
