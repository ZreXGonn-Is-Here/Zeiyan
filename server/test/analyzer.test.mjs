import test from "node:test";
import assert from "node:assert/strict";
import { analyzeNormalizedScan } from "../src/analyzer.mjs";

const scan = (overrides = {}) => ({
  schemaVersion: 1,
  scannedAt: "2026-12-24T01:00:00.000Z",
  platform: "android",
  deviceFacts: {},
  findings: [],
  ...overrides
});

test("does not label an empty scan as clean or safe", () => {
  const result = analyzeNormalizedScan(scan());
  assert.equal(result.riskScore, 0);
  assert.equal(result.riskBand, "no_flagged_signals");
  assert.equal(result.malwareVerdict, "not_determined");
  assert.match(result.summary, /does not prove/);
});

test("derives posture signals from screen lock and ADB facts", () => {
  const result = analyzeNormalizedScan(scan({
    deviceFacts: { secureLockEnabled: false, adbEnabled: true }
  }));
  assert.equal(result.signalCount, 2);
  assert.equal(result.riskScore, 30);
  assert.equal(result.riskBand, "moderate");
  assert.ok(result.findings.every((item) => item.origin === "server_rule"));
});

test("developer options alone remain informational", () => {
  const result = analyzeNormalizedScan(scan({
    deviceFacts: { developerOptionsEnabled: true }
  }));
  assert.equal(result.riskScore, 0);
  assert.equal(result.findings[0].severity, "info");
  assert.match(result.findings[0].summary, /not itself evidence/);
});

test("adds a stale-patch signal using scan timestamp", () => {
  const result = analyzeNormalizedScan(scan({
    deviceFacts: { securityPatch: "2025-01-01" }
  }));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].category, "patch");
  assert.equal(result.findings[0].severity, "high");
  assert.equal(result.malwareVerdict, "not_determined");
});

test("does not double count a category already submitted by the client", () => {
  const result = analyzeNormalizedScan(scan({
    deviceFacts: { secureLockEnabled: false },
    findings: [{
      id: "screen-lock-local",
      category: "screen_lock",
      severity: "medium",
      title: "Screen lock is disabled",
      summary: "The local check reports no secure screen lock.",
      confidence: "high",
      source: "local_check"
    }]
  }));
  assert.equal(result.findings.filter((item) => item.category === "screen_lock").length, 1);
});
