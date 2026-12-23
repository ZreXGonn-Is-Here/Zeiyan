import test from "node:test";
import assert from "node:assert/strict";
import { normalizeReportPayload } from "../src/validation.mjs";

const validPayload = () => ({
  consent: true,
  privacyNoticeVersion: "1",
  scan: {
    schemaVersion: 1,
    scannedAt: "2026-12-24T01:00:00.000Z",
    platform: "android",
    deviceFacts: { apiLevel: 35, secureLockEnabled: true },
    findings: [{
      id: "patch-001",
      category: "patch",
      severity: "medium",
      title: "Security patch is old",
      summary: "The reported patch date is older than the configured review threshold.",
      confidence: "high",
      source: "local_check"
    }]
  }
});

test("normalizes a consented minimal Android report", () => {
  const result = normalizeReportPayload(validPayload());
  assert.equal(result.platform, "android");
  assert.equal(result.findings.length, 1);
  assert.equal(result.deviceFacts.apiLevel, 35);
});

test("rejects reports without explicit consent", () => {
  const payload = validPayload();
  payload.consent = false;
  assert.throws(() => normalizeReportPayload(payload), /explicit_consent_required/);
});

test("rejects unknown device identifiers and fields", () => {
  const payload = validPayload();
  payload.scan.deviceFacts.serialNumber = "not-allowed";
  assert.throws(() => normalizeReportPayload(payload), /invalid_device_facts/);
});

test("rejects too many findings", () => {
  const payload = validPayload();
  payload.scan.findings = Array.from({ length: 101 }, (_, i) => ({
    id: "f-" + i,
    category: "other",
    severity: "info",
    title: "Observation",
    summary: "A limited test observation.",
    confidence: "low",
    source: "local_check"
  }));
  assert.throws(() => normalizeReportPayload(payload), /invalid_findings_count/);
});
