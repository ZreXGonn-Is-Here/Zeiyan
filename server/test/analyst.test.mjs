import test from "node:test";
import assert from "node:assert/strict";
import { analyzeNormalizedScan } from "../src/analyzer.mjs";
import { buildAnalystPlan } from "../src/analyst.mjs";

const makeScan = (findings = [], deviceFacts = {}) => ({
  schemaVersion: 1,
  scannedAt: "2026-12-24T01:00:00.000Z",
  platform: "android",
  deviceFacts,
  findings
});

const finding = (category, severity = "medium", id = category) => ({
  id, category, severity,
  title: "Test finding",
  summary: "Evidence supplied by a test fixture.",
  confidence: "medium",
  source: "local_check"
});

test("creates a follow-up for stale patch evidence without claiming a malware verdict", () => {
  const scan = makeScan([], { securityPatch: "2025-01-01" });
  const analysis = analyzeNormalizedScan(scan);
  const plan = buildAnalystPlan(scan, analysis);
  assert.equal(plan.engine, "zeiyan-analyst-rules");
  assert.ok(plan.actions.some((item) => item.id === "review_system_updates"));
  assert.equal(plan.aiProvider.enabled, false);
  assert.match(plan.coverage.limitations.join(" "), /bukan verdict|verdict malware/i);
});

test("requires user choice before a selected-file follow-up", () => {
  const scan = makeScan([finding("app_permission", "high")]);
  const plan = buildAnalystPlan(scan, analyzeNormalizedScan(scan));
  const action = plan.actions.find((item) => item.id === "inspect_selected_app");
  assert.ok(action);
  assert.equal(action.consentRequired, true);
  assert.equal(action.status, "awaiting_user_choice");
  assert.equal(action.permission, "user_selected_document");
});

test("deduplicates multiple findings that map to the same follow-up", () => {
  const scan = makeScan([
    finding("adb", "high", "adb-a"),
    finding("adb", "medium", "adb-b")
  ]);
  const plan = buildAnalystPlan(scan, analyzeNormalizedScan(scan));
  assert.equal(plan.actions.filter((item) => item.id === "review_adb").length, 1);
});

test("returns an honest no-follow-up state for an empty scan", () => {
  const scan = makeScan();
  const plan = buildAnalystPlan(scan, analyzeNormalizedScan(scan));
  assert.equal(plan.status, "no_follow_up_indicated");
  assert.equal(plan.actions.length, 0);
  assert.match(plan.summary, /bukan bukti perangkat bebas malware/i);
});
