# ZEIYAN AI Chat Setup

## Provider strategy

ZEIYAN uses the Gemini Developer API as its preferred cloud provider when `GEMINI_API_KEY` is configured. The default model is `gemini-4-hydrogen`; change it with `GEMINI_MODEL` only to a model currently available to the project and supporting `generateContent`.

Groq and OpenAI-compatible providers remain optional fallback configurations when Gemini is not configured. The Android app retains its local rule-based Companion as the offline fallback when the server or cloud provider is unavailable. This local mode is useful but is not a generative model and has more limited conversational ability.

Gemini uses the official `generateContent` REST API with the key sent in the `x-goog-api-key` header. The key remains on the server and is never included in the APK or request body.

## Server configuration

Set these variables in the server's private `.env` file:

- `GEMINI_API_KEY`: key created for the Google AI Studio project.
- `GEMINI_MODEL`: optional model ID; defaults to `gemini-4-hydrogen`.
- `GROQ_API_KEY` and `GROQ_MODEL`: optional fallback provider.
- `OPENAI_API_KEY` and `OPENAI_MODEL`: optional fallback provider.
- `AI_TIMEOUT_MS`: optional request timeout; defaults to 30000 and is bounded to 5000–60000.
- `AI_MAX_OUTPUT_TOKENS`: optional response cap; defaults to 700 and is bounded to 150–1200.

Copy relevant entries from `.env.example` into the server's private `.env`. Never commit `.env`, put keys in Android source/GitHub, or paste keys into chat, screenshots, issue reports, or mobile settings. Provider account eligibility, terms, age requirements, quotas, and billing should be managed with an authorized adult/server owner.

Restart the server after changing environment variables. `GET /health` reports whether a provider is configured and its provider name, but does not validate credentials. The first consented chat request tests the provider connection.

Official provider documentation:
- Gemini API key setup: https://ai.google.dev/gemini-api/docs/api-key
- Gemini API generateContent: https://ai.google.dev/api/generate-content
- Gemini models: https://ai.google.dev/gemini-api/docs/models

A free tier, if available to the project and model, has usage limits and may change. Do not promise unlimited free usage. Check the current project quota and pricing before enabling wider use.

For a remote phone-to-server connection, use a public HTTPS endpoint behind a maintained reverse proxy and firewall. Do not expose the raw Node port directly to the internet. The default `HOST=127.0.0.1` is appropriate for local development; configure host and deployment networking deliberately when using a remote server. HTTP is allowed only for local loopback development by the Android client.

## Chat privacy and behavior

- The user must explicitly enable the online-chat consent checkbox in the app.
- The request sends recent chat turns and a minimized security summary only.
- It does not send raw APKs, raw files, source code, hashes, installed package lists, device tokens, contacts, photos, or microphone data.
- ZEIYAN does not persist chat transcripts. Provider-side handling follows the selected provider's terms and data controls; do not assume identical retention or training policies across providers.
- The device bearer token stays in Android Keystore and is sent only in the HTTPS Authorization header.
- Without consent, device enrollment, network access, or a working cloud provider, the app falls back to its clearly labeled local rule-based Companion.
- AI answers are advisory. They cannot declare a device clean or infected based only on a heuristic score.
