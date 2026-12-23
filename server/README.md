# ZEIYAN API — authenticated prototype

This backend milestone adds one-time device enrollment and consent-gated normalized scan reports. It is still a **single-process development prototype**, not a public production service.

## Requirements and local setup

- Node.js 22 or newer
- npm

```sh
cd server
npm install
cp .env.example .env
npm run admin -- issue-code --ttl-hours=24
npm start
```

The admin command prints a random, one-use enrollment code. Give it only to the intended device owner through a private channel. It expires after the selected period (1–168 hours) and is stored as a SHA-256 digest. Do not paste it into source control, screenshots, or public chat.

The API binds to `127.0.0.1:8787` by default. Check `GET http://127.0.0.1:8787/health`.

## API routes

| Route | Authentication | Purpose |
|---|---|---|
| `GET /health` | No | Service capability/status |
| `POST /v1/enroll` | One-time code | Enroll a device and issue a bearer token |
| `POST /v1/reports` | Device bearer token + explicit consent | Store a normalized Android scan report |
| `GET /v1/reports` | Device bearer token | List that device's reports |
| `GET /v1/reports/:reportId` | Device bearer token | Read one of that device's reports |
| `DELETE /v1/reports/:reportId` | Device bearer token | Delete one of that device's reports |
| `POST /v1/device/revoke` | Device bearer token | Revoke the current device token |
| `POST /v1/analyze` | Device bearer token + explicit consent | Run deterministic posture rules against normalized findings (not AI) |\n| `POST /v1/analyze-code` | Device bearer token + explicit consent | Scan user-selected source text with static text rules (maximum 48 KiB) |

### Enrollment request

```json
{
  "enrollmentCode": "one-time-code-from-admin",
  "deviceLabel": "My Android"
}
```

The response contains an access token **once**. The server stores only its SHA-256 digest. A future Android client must store the token using Android Keystore-backed encrypted storage; never hardcode a token in the APK.\n\n### Static source-text analysis\n\n`POST /v1/analyze-code` accepts a source type and text supplied deliberately by the user. The server checks for references to sensitive Android capabilities and risky APIs; it does not execute the code, decompile APKs, or inspect another app automatically. The source text is processed in memory and is not written to the report store. The response includes only a SHA-256 digest and normalized indicator summaries, not source lines. Obvious embedded secrets are rejected, but users should remove credentials and private information before sending source. This is a small heuristic ruleset and can miss obfuscated or unfamiliar behavior.\n\n### Deterministic posture analysis\n\n`POST /v1/analyze` accepts the same consented, normalized scan schema as report creation. It evaluates submitted findings plus a small set of posture rules (screen-lock status, USB debugging, developer options, and patch age). It returns a transparent score, band, evidence summaries, and suggestions. The score is a prioritization heuristic—not a probability, independent forensic proof, or malware verdict. An empty result never means the device is guaranteed safe. The analysis response is not persisted unless the client separately submits the report to `POST /v1/reports`.

### Report request

Send `Authorization: Bearer <device-token>` and a JSON body with `consent: true`, `privacyNoticeVersion: "1"`, and a versioned `scan` object. The server allowlists fields, limits reports to 100 findings, and rejects unknown fields. See `src/validation.mjs` and `test/validation.test.mjs` for the contract.

Only normalized Android facts and concise finding summaries are accepted. The API does **not** accept APKs, arbitrary source code, raw files, file paths, serial numbers, messages, photos, contacts, passwords, or network captures.

Reports expire after seven days. A device can list and delete its own reports; it can also revoke its token. Each device is limited to 100 retained reports.

## Storage and prototype limits

- Store: local JSON file under `ZEIYAN_DATA_DIR` (default `server/data`), ignored by Git.
- File permissions are restricted on creation (directory 0700, data file 0600).
- Tokens and enrollment codes are stored as SHA-256 digests, not plaintext.
- Report retention is seven days; the server sweeps expired reports hourly and on startup, as well as during report-list and report-create operations.
- Single process / single host only. The JSON store is not safe for multiple server replicas or concurrent independent processes.
- No database encryption at rest, TLS termination, account recovery, admin console, AI provider, threat database, or APK analysis worker is included yet.

Keep the server bound to localhost while testing. Do not expose it to the public internet. A production deployment needs HTTPS, durable transactional storage, access controls, monitoring, backup and deletion policy, key management, and independent security review.
