# ZEIYAN AI Chat Setup

## What this enables

The Android assistant can use a server-side OpenAI Responses API connection. The Android APK never receives the provider API key. The ZEIYAN chat endpoint is authenticated with the enrolled device token, rate-limited, validates the chat payload, and does not write chat messages to the ZEIYAN report store.

## Server configuration

Set these environment variables on the server (never in Android source, GitHub files, or the APK):

- `OPENAI_API_KEY`: secret API key owned and managed by the server operator.
- `OPENAI_MODEL`: model identifier that is enabled for that API account.
- `OPENAI_TIMEOUT_MS`: optional request timeout; defaults to 30000 and is bounded to 5000–60000.
- `OPENAI_MAX_OUTPUT_TOKENS`: optional response cap; defaults to 700 and is bounded to 150–1200.

Copy the relevant entries from `.env.example` into the server's private `.env`. Do not commit `.env`. Do not paste keys into chat, source files, screenshots, issue reports, or mobile settings. For a minor project contributor, provider billing and account administration should be handled by an authorized adult/server owner.

Restart the server after changing environment variables. `GET /health` reports only whether a provider is configured; it never reveals credentials. A configured flag does not test the provider key or model; the first chat request performs that check.

For a remote phone-to-server connection, use a public HTTPS endpoint behind a maintained reverse proxy and firewall. Do not expose the raw Node port directly to the internet. The default `HOST=127.0.0.1` is appropriate for local development; configure the host and deployment networking deliberately when using a remote server. HTTP is allowed only for local loopback development by the Android client.

## Chat privacy and behavior

- The user must explicitly enable the online-chat consent checkbox in the app.
- The request sends the recent chat turns and a minimized security summary only.
- It does not send raw APKs, raw files, source code, hashes, installed package lists, device tokens, contacts, photos, or microphone data.
- ZEIYAN does not persist chat transcripts. The server sends `store: false` to the Responses API; provider-side handling is still governed by the provider account's data controls and terms.
- The device bearer token stays in Android Keystore and is sent only in the HTTPS Authorization header.
- Without explicit consent, without an enrolled device, or when the provider is unavailable, the app stays in clearly labeled offline-rule mode.
- AI answers are advisory. They cannot declare a device clean or infected based only on a heuristic score.

## API

Authenticated device endpoint: `POST /v1/chat`.

Payload version 2 requires `consent: true`, recent `messages` (up to 12), and optional minimized `context`. Responses are not stored by the ZEIYAN application. Chat requests have a separate per-device rate limit.
