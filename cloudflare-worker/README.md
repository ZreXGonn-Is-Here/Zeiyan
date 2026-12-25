# ZEIYAN Cloudflare Worker (migration candidate)

This directory is a new backend implementation. It does not replace the current Termux server until the Android client has been migrated and device tests pass.

## Cloudflare setup
1. Create D1 database named `zeiyan-db`.
2. Copy its database ID into `wrangler.toml` (replace the placeholder).
3. Apply schema: `npx wrangler d1 migrations apply zeiyan-db --remote`.
4. Add secret: `npx wrangler secret put GEMINI_API_KEY`.
5. Deploy: `npx wrangler deploy`.

## Important
- Keep `GEMINI_API_KEY` as a Worker secret; never put it in Android or Git.
- Guest tokens are random bearer credentials; only SHA-256 digests are stored in D1.
- Reports expire after 7 days; sessions expire after 30 days.
- Device scanning remains local. Only consented, normalized reports are uploaded.
- The source-code analysis route intentionally returns 501 until the existing static analyzer is ported and tested. Do not advertise it as available in this migration candidate.
- Configure D1 binding `DB` using the database ID from your Cloudflare dashboard.
- This candidate has not yet been deployed or tested against the user's Cloudflare account.
