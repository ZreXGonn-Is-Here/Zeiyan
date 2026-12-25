import { randomBytes } from "node:crypto";
import { updateStore, sha256, readStore } from "./store.mjs";

const [command, ...args] = process.argv.slice(2);

function argValue(name, fallback) {
  const item = args.find((value) => value.startsWith(name + "="));
  return item ? item.slice(name.length + 1) : fallback;
}

if (command === "issue-code") {
  const ttlHours = Number(argValue("--ttl-hours", "24"));
  if (!Number.isInteger(ttlHours) || ttlHours < 1 || ttlHours > 168) {
    console.error("TTL must be an integer from 1 to 168 hours.");
    process.exitCode = 1;
  } else {
    const code = randomBytes(24).toString("base64url");
    const now = Date.now();
    await updateStore((store) => {
      store.enrollmentCodes.push({
        digest: sha256(code),
        createdAt: new Date(now).toISOString(),
        expiresAt: new Date(now + ttlHours * 60 * 60 * 1000).toISOString(),
        usedAt: null
      });
    });
    console.log("One-time ZEIYAN enrollment code (show only to the intended device owner):");
    console.log(code);
    console.log("Expires in " + ttlHours + " hour(s). This code is displayed only once.");
  }
} else if (command === "list-devices") {
  const store = await readStore();
  for (const device of store.devices) {
    console.log(JSON.stringify({
      id: device.id,
      label: device.label,
      authType: device.authType || "managed",
      enrolledAt: device.enrolledAt,
      expiresAt: device.expiresAt || null,
      revokedAt: device.revokedAt
    }));
  }
} else {
  console.log("Usage:");
  console.log("  npm run admin -- issue-code [--ttl-hours=24]");
  console.log("  npm run admin -- list-devices");
}
