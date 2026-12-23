# ZEIYAN API — prototype

## Requirements

- Node.js 22 or newer
- npm

## Run locally

    cd server
    npm install
    cp .env.example .env
    npm start

Check GET http://127.0.0.1:8787/health.

## Current behavior

- Helmet security headers.
- JSON body limit of 32 KiB.
- Basic per-IP rate limit.
- Health endpoint.
- POST /v1/analyze intentionally returns HTTP 501.

There is no file upload, device enrollment, database, AI provider integration, or telemetry collection yet. Do not expose this prototype to the public internet. Never put provider API keys in Android source code. The next milestone is a reviewed authentication and consent contract, followed by deterministic indicator lookup before any AI feature.
