# ZEIYAN Cloudflare API

This directory contains the Cloudflare Workers backend used by the Android app.

## Production deployment

- Worker: `zeiyan-api`
- Entry point: `src/index.mjs`
- Deployment root: `cloudflare-worker/`
- Deploy command: `npx wrangler deploy`
- Public base URL: `https://zeiyan-api.zoldiakmolin.workers.dev`
- D1 binding: `DB` → `zeiyan-db`

Cloudflare's Git integration must use the `cloudflare-worker-migration` branch and `cloudflare-worker` as its root directory. Keep the Wrangler file as the configuration source of truth.

## Runtime configuration

Required secret (set in the Cloudflare Worker environment; never commit it):

- `GEMINI_API_KEY`: API key created for the Google AI Studio project.

Configured variable:

- `GEMINI_MODEL`: primary model; configured as `gemini-3.6-flash` and must be accessible to this API key.
- `GEMINI_FALLBACK_MODELS`: optional comma-separated fallback preference. A fallback is attempted only if Google's `models.list` confirms `generateContent` support for the current API key.

Optional variable:

- `GEMINI_THINKING_LEVEL`: `LOW`, `MEDIUM`, `HIGH`, or `XHIGH`; defaults to `LOW` for supported Gemini models.

The Worker retries transient failures with bounded exponential backoff and jitter, then queries Google `models.list` and attempts up to two fallback models actually exposed to this API key. It never assumes a documented model ID is available to the key. A per-isolate circuit breaker temporarily skips a model after repeated failures; it is best-effort and is not shared globally across Worker isolates. The total request budget is bounded. Errors returned to the app are sanitized; logs include request ID, model, attempt, stage, elapsed time, and upstream HTTP status where available. Never log API keys, bearer tokens, or full conversation contents.

## Routes

- `GET /health`: service and configuration status. `aiEnabled` / `aiConfigured` mean the secret exists; `aiReadiness: "not_probed"` makes clear that health does not call the provider and does not prove inference availability.
- `POST /v1/guest`: creates a 30-day Guest session. The raw bearer token is returned once; only its SHA-256 digest is stored.
- `GET /v1/device/session`: validates the current device session.
- `POST /v1/device/revoke`: revokes the current session.
- `POST /v1/analyze`: deterministic analysis of a normalized Android scan.
- `POST /v1/analyst/plan`: deterministic follow-up recommendations; it does not call generative AI.
- `POST /v1/reports`, `GET /v1/reports`, `GET /v1/reports/:id`, `DELETE /v1/reports/:id`: consented report storage and retrieval.
- `POST /v1/chat`: consent-gated online chat through the configured Gemini model. Chat transcripts are not stored by this Worker.
- `POST /v1/analyze-code`: static text-rule analysis of source code explicitly submitted by the user; not a malware verdict.

## Data and safety boundaries

- Device scanning is performed locally by the Android app. The Worker only analyzes data explicitly submitted to its endpoints.
- Reports contain normalized device facts and findings, not APKs or raw personal files. Reports expire after seven days.
- Guest sessions expire after 30 days.
- Online chat requires explicit consent. Recent chat messages and a minimized security context are sent to the configured AI provider. The Worker does not persist chat transcripts.
- AI output is advisory. Neither a score nor a text-rule match proves that a device is infected or clean.
- The API key remains in the Worker secret store and must never be placed in Android source, Git, logs, or chat.

## Observability

Workers Logs are enabled in `wrangler.toml` for persisted invocation and custom logs. The free Cloudflare plan has a daily log-ingestion allowance; avoid adding high-volume or sensitive payload logging.

## Deployment verification

After a deployment, verify in this order:

1. The Cloudflare deployment reports success for the intended branch and root directory.
2. `GET /health` returns `status: "ok"`.
3. A consented Guest session can be created.
4. A consented chat returns a provider response. A successful health check or Guest session does not establish AI availability.
5. Inspect the matching request ID in Workers Logs only if the chat test fails.

Do not repeat successful setup steps when investigating a later-stage failure. Diagnose the specific failing route and stage.
