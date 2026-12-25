import test from "node:test";
import assert from "node:assert/strict";
import {
  createGuestSession,
  GUEST_SESSION_TTL_DAYS,
  isDeviceActive
} from "../src/guest-session.mjs";
import { createHash } from "node:crypto";

test("creates a random guest token and stores only its SHA-256 digest", () => {
  const now = Date.UTC(2026, 11, 25);
  const first = createGuestSession({ now });
  const second = createGuestSession({ now });

  assert.match(first.accessToken, /^[A-Za-z0-9_-]{40,}$/);
  assert.notEqual(first.accessToken, second.accessToken);
  assert.notEqual(first.device.id, second.device.id);
  assert.equal(first.device.authType, "guest");
  assert.equal(first.device.label, "ZEIYAN Guest");
  assert.equal(first.device.tokenDigest, createHash("sha256").update(first.accessToken).digest("hex"));
  assert.equal(JSON.stringify(first.device).includes(first.accessToken), false);
  assert.equal(first.device.revokedAt, null);
});

test("guest session expires after the configured lifetime", () => {
  const now = Date.UTC(2026, 11, 25);
  const session = createGuestSession({ now });
  const expiry = Date.parse(session.device.expiresAt);

  assert.equal(expiry - now, GUEST_SESSION_TTL_DAYS * 86_400_000);
  assert.equal(isDeviceActive(session.device, expiry - 1), true);
  assert.equal(isDeviceActive(session.device, expiry), false);
});

test("legacy sessions without an expiry remain compatible", () => {
  assert.equal(isDeviceActive({ revokedAt: null }), true);
  assert.equal(isDeviceActive({ revokedAt: "2026-12-25T00:00:00.000Z" }), false);
  assert.equal(isDeviceActive({ revokedAt: null, expiresAt: "not-a-date" }), false);
});
