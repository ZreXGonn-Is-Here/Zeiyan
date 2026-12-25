import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const serverDir = fileURLToPath(new URL("../", import.meta.url));

async function freePort() {
  const listener = createServer();
  await new Promise((resolve, reject) => {
    listener.once("error", reject);
    listener.listen(0, "127.0.0.1", resolve);
  });
  const address = listener.address();
  await new Promise((resolve, reject) => listener.close((error) => error ? reject(error) : resolve()));
  return address.port;
}

async function waitForHealth(baseUrl, child) {
  for (let attempt = 0; attempt < 80; attempt += 1) {
    if (child.exitCode !== null) throw new Error("ZEIYAN test server exited before becoming ready.");
    try {
      const response = await fetch(baseUrl + "/health");
      if (response.ok) return;
    } catch {
      // The local server may need a moment to bind its port.
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error("ZEIYAN test server did not become ready.");
}

test("guest API issues a limited session, authenticates it, and supports revocation", async (t) => {
  const port = await freePort();
  const dataDir = await mkdtemp(path.join(tmpdir(), "zeiyan-guest-api-"));
  const child = spawn(process.execPath, ["src/server.mjs"], {
    cwd: serverDir,
    env: {
      ...process.env,
      HOST: "127.0.0.1",
      PORT: String(port),
      ZEIYAN_DATA_DIR: dataDir,
      AI_PROVIDER_FAILOVER: "false"
    },
    stdio: ["ignore", "ignore", "pipe"]
  });
  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => { stderr += chunk; });

  t.after(async () => {
    if (child.exitCode === null) {
      child.kill("SIGTERM");
      await Promise.race([
        new Promise((resolve) => child.once("exit", resolve)),
        new Promise((resolve) => setTimeout(() => {
          child.kill("SIGKILL");
          resolve();
        }, 3000))
      ]);
    }
    await rm(dataDir, { recursive: true, force: true });
  });

  const baseUrl = "http://127.0.0.1:" + port;
  try {
    await waitForHealth(baseUrl, child);
  } catch (error) {
    throw new Error(error.message + (stderr ? "\n" + stderr : ""));
  }

  const invalid = await fetch(baseUrl + "/v1/guest", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ label: "not-accepted" })
  });
  assert.equal(invalid.status, 400);

  const created = await fetch(baseUrl + "/v1/guest", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}"
  });
  assert.equal(created.status, 201);
  assert.equal(created.headers.get("cache-control"), "no-store");

  const session = await created.json();
  assert.match(session.accessToken, /^[A-Za-z0-9_-]{40,}$/);
  assert.equal(session.device.authType, "guest");
  assert.equal(session.device.label, "ZEIYAN Guest");
  assert.ok(Date.parse(session.device.expiresAt) > Date.now());

  const authorization = { authorization: "Bearer " + session.accessToken };
  const sessionStatus = await fetch(baseUrl + "/v1/device/session", { headers: authorization });
  assert.equal(sessionStatus.status, 200);
  const activeDevice = (await sessionStatus.json()).device;
  assert.equal(activeDevice.authType, "guest");
  assert.equal(activeDevice.expiresAt, session.device.expiresAt);
  const reports = await fetch(baseUrl + "/v1/reports", { headers: authorization });
  assert.equal(reports.status, 200);
  assert.deepEqual((await reports.json()).reports, []);

  const revoked = await fetch(baseUrl + "/v1/device/revoke", {
    method: "POST",
    headers: { ...authorization, "content-type": "application/json" },
    body: "{}"
  });
  assert.equal(revoked.status, 200);

  const denied = await fetch(baseUrl + "/v1/reports", { headers: authorization });
  assert.equal(denied.status, 401);
  const expiredSessionStatus = await fetch(baseUrl + "/v1/device/session", { headers: authorization });
  assert.equal(expiredSessionStatus.status, 401);
});
