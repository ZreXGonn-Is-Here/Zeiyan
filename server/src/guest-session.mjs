import { createHash, randomBytes, randomUUID } from "node:crypto";

export const GUEST_SESSION_TTL_DAYS = 30;
export const MAX_ACTIVE_GUEST_SESSIONS = 10_000;

export function createGuestSession({ now = Date.now(), label = "ZEIYAN Guest" } = {}) {
  const timestamp = now instanceof Date ? now.getTime() : Number(now);
  if (!Number.isFinite(timestamp)) throw new TypeError("invalid_guest_session_time");

  const accessToken = randomBytes(32).toString("base64url");
  const enrolledAt = new Date(timestamp).toISOString();
  const expiresAt = new Date(timestamp + GUEST_SESSION_TTL_DAYS * 86_400_000).toISOString();

  return {
    accessToken,
    device: {
      id: randomUUID(),
      label,
      tokenDigest: createHash("sha256").update(accessToken, "utf8").digest("hex"),
      authType: "guest",
      enrolledAt,
      expiresAt,
      revokedAt: null
    }
  };
}

export function isDeviceActive(device, now = Date.now()) {
  if (!device || device.revokedAt !== null) return false;
  if (device.expiresAt === undefined || device.expiresAt === null) return true;
  const expiry = Date.parse(device.expiresAt);
  return Number.isFinite(expiry) && expiry > now;
}
