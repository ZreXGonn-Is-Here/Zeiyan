import express from "express";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
import { randomBytes, createHash, timingSafeEqual, randomUUID } from "node:crypto";
import { readStore, updateStore } from "./store.mjs";
import { normalizeReportPayload } from "./validation.mjs";
import { analyzeNormalizedScan } from "./analyzer.mjs";
import { buildAnalystPlan } from "./analyst.mjs";
import { normalizeChatRequest } from "./chat-validation.mjs";
import { generateAiChatReply, getAiProviderStatus, isAiProviderConfigured } from "./ai-chat.mjs";
import { analyzeSourceCodeRequest } from "./code-analyzer.mjs";
import { createGuestSession, GUEST_SESSION_TTL_DAYS, isDeviceActive, MAX_ACTIVE_GUEST_SESSIONS } from "./guest-session.mjs";

const app = express();
const port = Number(process.env.PORT || 8787);
const host = process.env.HOST || "127.0.0.1";
const REPORT_RETENTION_DAYS = 7;
const MAX_REPORTS_PER_DEVICE = 100;
const MAX_REPORTS_TOTAL = 10_000;

app.disable("x-powered-by");
app.use(helmet());
app.use(express.json({ limit: "256kb", strict: true }));
app.use(rateLimit({
  windowMs: 60_000,
  limit: 60,
  standardHeaders: "draft-8",
  legacyHeaders: false
}));

const guestSessionLimiter = rateLimit({
  windowMs: 60 * 60_000,
  limit: 8,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "guest_session_rate_limited" }
});

const enrollmentLimiter = rateLimit({
  windowMs: 15 * 60_000,
  limit: 5,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "enrollment_rate_limited" }
});

const codeAnalysisLimiter = rateLimit({
  windowMs: 15 * 60_000,
  limit: 5,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "code_analysis_rate_limited" }
});

const chatIpLimiter = rateLimit({
  windowMs: 15 * 60_000,
  limit: 40,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "chat_ip_rate_limited" }
});

const chatLimiter = rateLimit({
  windowMs: 15 * 60_000,
  limit: 20,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  keyGenerator: (req) => req.device.id,
  message: { error: "chat_rate_limited" }
});

function digest(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function safeDigestEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string" || !/^[a-f0-9]{64}$/i.test(left) || !/^[a-f0-9]{64}$/i.test(right)) return false;
  return timingSafeEqual(Buffer.from(left, "hex"), Buffer.from(right, "hex"));
}

function pruneExpiredReports(store) {
  const now = Date.now();
  store.reports = store.reports.filter((report) => Date.parse(report.expiresAt) > now);
}

function requireDevice(req, res, next) {
  const header = req.get("authorization") || "";
  const match = header.match(/^Bearer ([A-Za-z0-9_-]{40,100})$/);
  if (!match) return res.status(401).json({ error: "device_authentication_required" });

  const tokenHash = digest(match[1]);
  readStore()
    .then((store) => {
      const device = store.devices.find((item) =>
        isDeviceActive(item) && safeDigestEqual(item.tokenDigest, tokenHash)
      );
      if (!device) return res.status(401).json({ error: "invalid_or_revoked_device_token" });
      req.device = { id: device.id, label: device.label, authType: device.authType || "managed", expiresAt: device.expiresAt || null };
      next();
    })
    .catch(next);
}

app.get("/health", (_req, res) => {
  const aiStatus = getAiProviderStatus();
  res.status(200).json({
    service: "zeiyan-security-api",
    status: "ok",
    stage: "prototype",
    deviceEnrollment: true,
    guestAccess: true,
    guestSessionTtlDays: GUEST_SESSION_TTL_DAYS,
    reportIngestion: true,
    deterministicAnalysis: true,
    sourceCodeAnalysis: true,
    aiEnabled: aiStatus.enabled,
    aiProvider: aiStatus.provider,
    aiConfiguredProviders: aiStatus.providers,
    aiProviderFailover: aiStatus.failoverEnabled,
    fileUploadEnabled: false
  });
});

app.post("/v1/guest", guestSessionLimiter, async (req, res, next) => {
  try {
    const body = req.body ?? {};
    if (!body || typeof body !== "object" || Array.isArray(body) || Object.keys(body).length !== 0) {
      return res.status(400).json({ error: "invalid_guest_session_request" });
    }

    const session = await updateStore((store) => {
      const activeGuests = store.devices.filter((item) =>
        item.authType === "guest" && isDeviceActive(item)
      ).length;
      if (activeGuests >= MAX_ACTIVE_GUEST_SESSIONS) return null;

      const created = createGuestSession();
      store.devices.push(created.device);
      return created;
    });

    if (!session) {
      return res.status(503).json({ error: "guest_session_capacity_reached" });
    }

    res.set("Cache-Control", "no-store");
    return res.status(201).json({
      device: {
        id: session.device.id,
        label: session.device.label,
        authType: session.device.authType,
        expiresAt: session.device.expiresAt
      },
      accessToken: session.accessToken,
      tokenType: "Bearer",
      notice: "Guest session created. The token is shown once and must be stored securely."
    });
  } catch (error) {
    next(error);
  }
});

app.post("/v1/enroll", enrollmentLimiter, async (req, res, next) => {
  try {
    const body = req.body;
    if (!body || typeof body !== "object" || Array.isArray(body) ||
        Object.keys(body).length !== 2 ||
        typeof body.enrollmentCode !== "string" ||
        typeof body.deviceLabel !== "string") {
      return res.status(400).json({ error: "invalid_enrollment_request" });
    }
    const enrollmentCode = body.enrollmentCode.trim();
    const label = body.deviceLabel.trim();
    if (!/^[A-Za-z0-9_-]{24,100}$/.test(enrollmentCode) || label.length < 2 || label.length > 50) {
      return res.status(400).json({ error: "invalid_enrollment_request" });
    }

    const token = randomBytes(32).toString("base64url");
    const tokenDigest = digest(token);
    const now = new Date();
    const device = await updateStore((store) => {
      const codeHash = digest(enrollmentCode);
      const code = store.enrollmentCodes.find((item) =>
        item.usedAt === null && Date.parse(item.expiresAt) > now.getTime() &&
        safeDigestEqual(item.digest, codeHash)
      );
      if (!code) return null;
      code.usedAt = now.toISOString();
      const created = {
        id: randomUUID(),
        label,
        tokenDigest,
        enrolledAt: now.toISOString(),
        revokedAt: null
      };
      store.devices.push(created);
      return { id: created.id, label: created.label, enrolledAt: created.enrolledAt };
    });

    if (!device) return res.status(403).json({ error: "invalid_expired_or_used_enrollment_code" });
    return res.status(201).json({
      device,
      accessToken: token,
      tokenType: "Bearer",
      warning: "Store this token securely. It is shown only once and cannot be recovered."
    });
  } catch (error) {
    next(error);
  }
});

app.post("/v1/analyze-code", requireDevice, codeAnalysisLimiter, (req, res) => {
  try {
    const analysis = analyzeSourceCodeRequest(req.body);
    return res.status(200).json({
      analysis,
      notice: "Static text-rule analysis only. Source text is not saved in the report store, and matches are not a malware verdict."
    });
  } catch (error) {
    const clientErrors = [
      "invalid_code_request",
      "invalid_code_request_fields",
      "explicit_code_consent_required",
      "unsupported_source_type",
      "empty_source_code",
      "source_code_too_large",
      "possible_secret_detected_remove_before_upload"
    ];
    if (clientErrors.includes(error.message)) return res.status(400).json({ error: error.message });
    return res.status(500).json({ error: "code_analysis_failed" });
  }
});

app.post("/v1/reports", requireDevice, async (req, res, next) => {
  try {
    const scan = normalizeReportPayload(req.body);
    const createdAt = new Date();
    const report = await updateStore((store) => {
      pruneExpiredReports(store);
      if (store.reports.length >= MAX_REPORTS_TOTAL) {
        const error = new Error("report_capacity_reached");
        error.status = 503;
        throw error;
      }
      const own = store.reports.filter((item) => item.deviceId === req.device.id);
      if (own.length >= MAX_REPORTS_PER_DEVICE) {
        own.sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));
        const oldest = own[0];
        store.reports = store.reports.filter((item) => item.id !== oldest.id);
      }
      const item = {
        id: randomUUID(),
        deviceId: req.device.id,
        createdAt: createdAt.toISOString(),
        expiresAt: new Date(createdAt.getTime() + REPORT_RETENTION_DAYS * 86_400_000).toISOString(),
        scan
      };
      store.reports.push(item);
      return item;
    });
    return res.status(201).json({
      reportId: report.id,
      createdAt: report.createdAt,
      expiresAt: report.expiresAt,
      storedFields: ["scan timestamp", "Android version facts", "normalized findings"],
      notice: "No APK, source code, raw file, or personal media was uploaded."
    });
  } catch (error) {
    if (error.message?.startsWith("invalid_") || error.message === "explicit_consent_required" ||
        error.message === "unsupported_scan_schema") {
      return res.status(400).json({ error: error.message });
    }
    next(error);
  }
});

app.get("/v1/reports", requireDevice, async (req, res, next) => {
  try {
    const reports = await updateStore((store) => {
      pruneExpiredReports(store);
      return store.reports
        .filter((item) => item.deviceId === req.device.id)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
        .map((item) => ({
          id: item.id,
          createdAt: item.createdAt,
          expiresAt: item.expiresAt,
          findingCount: item.scan.findings.length
        }));
    });
    return res.json({ reports });
  } catch (error) {
    next(error);
  }
});

app.get("/v1/reports/:reportId", requireDevice, async (req, res, next) => {
  try {
    const store = await readStore();
    const report = store.reports.find((item) =>
      item.id === req.params.reportId && item.deviceId === req.device.id &&
      Date.parse(item.expiresAt) > Date.now()
    );
    if (!report) return res.status(404).json({ error: "report_not_found" });
    return res.json({ report });
  } catch (error) {
    next(error);
  }
});

app.delete("/v1/reports/:reportId", requireDevice, async (req, res, next) => {
  try {
    const deleted = await updateStore((store) => {
      const before = store.reports.length;
      store.reports = store.reports.filter((item) =>
        !(item.id === req.params.reportId && item.deviceId === req.device.id)
      );
      return before !== store.reports.length;
    });
    if (!deleted) return res.status(404).json({ error: "report_not_found" });
    return res.status(200).json({ deleted: true });
  } catch (error) {
    next(error);
  }
});

app.get("/v1/device/session", requireDevice, (req, res) => {
  res.set("Cache-Control", "no-store");
  return res.json({ device: req.device });
});

app.post("/v1/device/revoke", requireDevice, async (req, res, next) => {
  try {
    await updateStore((store) => {
      const device = store.devices.find((item) => item.id === req.device.id);
      if (device) device.revokedAt = new Date().toISOString();
    });
    return res.json({ revoked: true, message: "This device token can no longer access ZEIYAN." });
  } catch (error) {
    next(error);
  }
});

// Device-posture analysis remains deterministic; online chat is an optional consent-gated provider integration.
app.post("/v1/analyze", requireDevice, (req, res) => {
  try {
    const scan = normalizeReportPayload(req.body);
    const analysis = analyzeNormalizedScan(scan);
    return res.status(200).json({
      analysis,
      notice: "Advisory rule analysis only. No APK/source code was uploaded, and no malware verdict was determined."
    });
  } catch (error) {
    if (error.message?.startsWith("invalid_") || error.message === "explicit_consent_required" ||
        error.message === "unsupported_scan_schema") {
      return res.status(400).json({ error: error.message });
    }
    return res.status(500).json({ error: "analysis_failed" });
  }
});


/**
 * Produces a transparent follow-up plan from the same consented report schema.
 * This endpoint does not run scans or call an AI provider.
 */
app.post("/v1/analyst/plan", requireDevice, (req, res) => {
  try {
    const scan = normalizeReportPayload(req.body);
    const analysis = analyzeNormalizedScan(scan);
    const plan = buildAnalystPlan(scan, analysis);
    return res.status(200).json({
      plan,
      notice: "Deterministic recommendations only. No additional scan was run and no AI provider was called."
    });
  } catch (error) {
    if (error.message?.startsWith("invalid_") || error.message === "explicit_consent_required" ||
        error.message === "unsupported_scan_schema") {
      return res.status(400).json({ error: error.message });
    }
    return res.status(500).json({ error: "analyst_plan_failed" });
  }
});

app.post("/v1/chat", requireDevice, chatIpLimiter, chatLimiter, async (req, res) => {
  let request;
  try {
    const aiStatus = getAiProviderStatus();
    request = normalizeChatRequest(req.body, {
      providerFailoverEnabled: aiStatus.failoverEnabled
    });
  } catch (error) {
    const clientErrors = new Set([
      "invalid_chat_request",
      "explicit_chat_consent_required",
      "invalid_chat_messages",
      "invalid_chat_message",
      "invalid_chat_role",
      "invalid_chat_message",
      "invalid_chat_context",
      "last_chat_message_must_be_user"
    ]);
    if (clientErrors.has(error.message)) return res.status(400).json({ error: error.message });
    return res.status(400).json({ error: "invalid_chat_request" });
  }

  if (!isAiProviderConfigured()) {
    return res.status(503).json({
      error: "ai_provider_not_configured",
      notice: "Online AI is disabled until the server operator configures a provider."
    });
  }

  try {
    const result = await generateAiChatReply(request);
    res.set("Cache-Control", "no-store");
    return res.status(200).json({
      reply: result.reply,
      provider: result.provider,
      model: result.model,
      attempts: result.attempts,
      fallbackUsed: result.fallbackUsed,
      stored: false,
      notice: "Chat is not stored by the ZEIYAN server. Provider-side data handling follows the provider account settings."
    });
  } catch (error) {
    const code = error?.code || "ai_provider_request_failed";
    const statusByCode = {
      ai_provider_not_configured: 503,
      ai_provider_timeout: 504,
      ai_provider_rate_limited: 503,
      ai_provider_temporarily_unavailable: 503,
      ai_provider_unreachable: 503,
      ai_provider_content_blocked: 422,
      ai_provider_auth_failed: 502,
      ai_provider_model_unavailable: 502,
      ai_provider_bad_request: 502,
      ai_provider_invalid_response: 502,
      ai_provider_empty_response: 502,
      ai_provider_request_failed: 502
    };
    const status = statusByCode[code] || 502;
    if (Number.isFinite(error?.retryAfterMs) && error.retryAfterMs > 0) {
      res.set("Retry-After", String(Math.max(1, Math.ceil(error.retryAfterMs / 1000))));
    }
    res.set("Cache-Control", "no-store");
    return res.status(status).json({
      error: code,
      provider: error?.provider || null,
      retryable: error?.retryable === true,
      fallbackAttempted: error?.fallbackAttempted === true,
      notice: code === "ai_provider_temporarily_unavailable"
        ? "Penyedia AI sedang sibuk atau mengalami gangguan sementara. Coba lagi nanti; mode lokal tetap tersedia."
        : code === "ai_provider_rate_limited"
          ? "Batas permintaan penyedia AI tercapai. Tunggu sebelum mencoba lagi."
          : code === "ai_provider_timeout"
            ? "Penyedia AI tidak merespons dalam batas waktu."
            : code === "ai_provider_auth_failed"
              ? "Autentikasi penyedia AI gagal. Periksa konfigurasi server."
              : code === "ai_provider_model_unavailable"
                ? "Model AI yang dikonfigurasi tidak tersedia."
                : code === "ai_provider_content_blocked"
                  ? "Permintaan ditolak oleh kebijakan keselamatan penyedia AI."
                  : "Penyedia AI belum dapat memproses permintaan."
    });
  }
});

app.use((_req, res) => res.status(404).json({ error: "not_found" }));

app.use((err, _req, res, _next) => {
  if (err instanceof SyntaxError && "body" in err) return res.status(400).json({ error: "invalid_json" });
  if (err?.type === "entity.too.large") return res.status(413).json({ error: "request_too_large" });
  const status = Number.isInteger(err?.status) ? err.status : 500;
  if (status >= 500) console.error("request_failed", { name: err?.name || "Error", code: err?.message || "unknown" });
  return res.status(status).json({ error: status === 503 ? "service_capacity_reached" : "internal_error" });
});

async function removeExpiredReports() {
  await updateStore((store) => pruneExpiredReports(store));
}

void removeExpiredReports().catch((error) => {
  console.error("initial_retention_sweep_failed", { name: error?.name || "Error" });
});
const retentionSweep = setInterval(() => {
  void removeExpiredReports().catch((error) => {
    console.error("retention_sweep_failed", { name: error?.name || "Error" });
  });
}, 60 * 60_000);
retentionSweep.unref();

app.listen(port, host, () => {
  console.log("ZEIYAN API prototype listening on http://" + host + ":" + port);
});
