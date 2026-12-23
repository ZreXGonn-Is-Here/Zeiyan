import express from "express";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";

const app = express();
const port = Number(process.env.PORT || 8787);
const host = process.env.HOST || "127.0.0.1";

app.disable("x-powered-by");
app.use(helmet());
app.use(express.json({ limit: "32kb", strict: true }));
app.use(rateLimit({ windowMs: 60_000, limit: 60, standardHeaders: "draft-8", legacyHeaders: false }));

app.get("/health", (_req, res) => {
  res.status(200).json({ service: "zeiyan-security-api", status: "ok", stage: "prototype", analysisEnabled: false });
});

// No upload or AI endpoint is enabled in this prototype.
// Those features require enrollment, explicit consent, isolated processing,
// retention/deletion controls, and a reviewed analysis pipeline.
app.post("/v1/analyze", (_req, res) => {
  res.status(501).json({ error: "not_implemented", message: "Remote analysis is not enabled. Local checks remain available." });
});

app.use((err, _req, res, _next) => {
  if (err instanceof SyntaxError && "body" in err) return res.status(400).json({ error: "invalid_json" });
  if (err?.type === "entity.too.large") return res.status(413).json({ error: "request_too_large" });
  console.error("request_failed", { name: err?.name || "Error" });
  return res.status(500).json({ error: "internal_error" });
});

app.listen(port, host, () => console.log("ZEIYAN API prototype listening on http://" + host + ":" + port));
