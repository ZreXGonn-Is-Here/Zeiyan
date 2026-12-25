# ZEIYAN AI Chat Setup

## Provider strategy

ZEIYAN uses the Gemini Developer API as its preferred cloud provider when `GEMINI_API_KEY` is configured. The default model is `gemini-4-hydrogen`; change `GEMINI_MODEL` only to a model currently available to the project and supporting `generateContent`.

Groq and OpenAI-compatible providers can be configured as alternate providers. **Cross-provider failover is disabled by default**. With the default setting, ZEIYAN retries transient failures against the selected primary provider but does not send the conversation to another provider.

To enable cross-provider failover, set `AI_PROVIDER_FAILOVER=true`. When enabled, provider order is Gemini, Groq, then OpenAI, limited to the providers whose key and model are configured. ZEIYAN tries the next configured provider after a provider fails. Content-safety blocks are not retried or routed to another provider.

Enabling failover means the recent conversation turns and minimized security context may be sent to more than one configured AI provider. Review each provider's terms, privacy controls, retention, eligibility, quotas, and billing before enabling it. The updated Android notice (privacy notice version 3) explains this behavior. The server rejects older privacy notice versions while failover is enabled.

The Android app always retains its local rule-based Companion as an offline fallback when the server or cloud provider is unavailable. This local mode is not a generative model and has more limited conversational ability.

## Reliability behavior

- Transient HTTP statuses (408, 425, 429, 500, 502, 503, and 504) are retried on the same provider with bounded backoff.
- Network failures and request timeouts are also retried within the configured attempt and total-time budgets.
- Authentication, model, malformed-request, empty-response, and content-safety errors are classified separately. Non-retryable failures are not repeatedly sent to the same provider.
- Provider response bodies are never returned to the Android app or written to application logs. Public errors contain only sanitized error codes and safe status metadata.
- The total backend chat budget is bounded below the Android client's 70-second response timeout.
- A successful response includes the provider and model used. The app still falls back to its local Companion if the server cannot obtain a usable online response.

## Server configuration

Set these variables in the server's private `.env` file:

- `GEMINI_API_KEY`: key created for the Google AI Studio project.
- `GEMINI_MODEL`: optional model ID; defaults to `gemini-4-hydrogen`.
- `GEMINI_THINKING_LEVEL`: optional Hydrogen reasoning level; defaults to `LOW` for faster chat replies. Supported values are `LOW`, `MEDIUM`, `HIGH`, and `XHIGH`. This setting is applied when the configured model is `gemini-4-hydrogen`.
- `GROQ_API_KEY` and `GROQ_MODEL`: optional alternate provider.
- `OPENAI_API_KEY` and `OPENAI_MODEL`: optional alternate provider.
- `AI_PROVIDER_FAILOVER`: optional; defaults to `false`. Set to `true` only after reviewing the additional provider data transfer described above.
- `AI_TIMEOUT_MS`: per-attempt timeout; defaults to 20000 ms and is bounded to 5000–60000 ms.
- `AI_TOTAL_TIMEOUT_MS`: total request budget; defaults to 60000 ms and is bounded to 10000–65000 ms.
- `AI_RETRY_ATTEMPTS`: total attempts per provider, including the first request; defaults to 2 and is bounded to 1–3.
- `AI_RETRY_BASE_DELAY_MS`: base retry delay; defaults to 500 ms.
- `AI_RETRY_MAX_DELAY_MS`: maximum retry/Retry-After delay; defaults to 5000 ms.
- `AI_MAX_OUTPUT_TOKENS`: response cap; defaults to 700 and is bounded to 150–1200.

Copy relevant entries from `.env.example` into the server's private `.env`. Never commit `.env`, put keys in Android source/GitHub, or paste keys into chat, screenshots, issue reports, or mobile settings. Provider account eligibility, terms, quotas, and billing should be managed by the authorized server operator.

Restart the server after changing environment variables. `GET /health` reports whether a provider is configured, the primary provider, configured provider names, and whether failover is enabled. It does not validate credentials. The first consented chat request tests the provider connection.

Gemini uses the official `generateContent` REST API with the key sent in the `x-goog-api-key` header. The key remains on the server and is never included in the APK or request body.

Official provider documentation:
- Gemini API key setup: https://ai.google.dev/gemini-api/docs/api-key
- Gemini API generateContent: https://ai.google.dev/api/generate-content
- Gemini models: https://ai.google.dev/gemini-api/docs/models

A free tier, if available to the project and model, has usage limits and may change. Do not promise unlimited free usage. Check the current project quota and pricing before enabling wider use.

For a remote phone-to-server connection, use a public HTTPS endpoint behind a maintained reverse proxy and firewall. Do not expose the raw Node port directly to the internet. The default `HOST=127.0.0.1` is appropriate for local development; configure host and deployment networking deliberately when using a remote server. HTTP is allowed only for local loopback development by the Android client.

## Device access without manual enrollment

The Android app uses an expiring Guest session for optional server features. A normal user does not need an administrator-issued enrollment code, a device name, or a Google account.

- The app creates a Guest session only when the user explicitly enables an online feature or chooses to connect in Server Settings.
- `POST /v1/guest` issues a random 256-bit bearer token. The server stores only its SHA-256 digest; the raw token is returned once and kept encrypted by Android Keystore.
- Guest sessions expire after 30 days. The Android client can automatically create a replacement if a session expires or is revoked.
- Guest-session creation is rate-limited to 8 requests per IP per hour and capped at 10,000 active Guest sessions per server instance. Chat requests also have a per-IP limit in addition to the per-session limit.
- The older administrator-issued `/v1/enroll` flow remains available for managed deployments, but it is not required by the normal Android user flow.
- Local scanning and the local Companion do not depend on a Guest session or a reachable server.

The current file-backed store and in-memory rate limits are intended for a single-instance prototype. Before public deployment, use shared persistent storage, coordinated rate limiting, HTTPS behind a maintained reverse proxy, operational monitoring, and abuse controls suitable for the expected traffic. Do not expose the prototype Node port directly to the internet.

## Chat privacy and behavior

- The user must explicitly enable the online-chat consent checkbox in the app.
- The request sends recent chat turns and a minimized security summary only.
- It does not send raw APKs, raw files, source code, hashes, installed package lists, device tokens, contacts, photos, or microphone data.
- ZEIYAN does not persist chat transcripts. Provider-side handling follows the selected provider's terms and data controls; do not assume identical retention or training policies across providers.
- When failover is enabled, the same minimized chat request may be sent to an alternate configured provider after a failure. The Android privacy notice version 3 discloses this possibility; older consent versions are not accepted in failover mode.
- The device bearer token stays in Android Keystore and is sent only in the HTTPS Authorization header. It is not forwarded to an AI provider.
- Without online consent, network access, or a working cloud provider, the app falls back to its clearly labeled local rule-based Companion. The online session is created automatically after consent and is not a prerequisite for local features.
- AI answers are advisory. They cannot declare a device clean or infected based only on a heuristic score.
