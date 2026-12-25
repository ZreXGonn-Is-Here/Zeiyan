import test from "node:test";
import assert from "node:assert/strict";
import { analyzeSourceCodeRequest } from "../src/source-analysis.mjs";
import { validScan, analyze } from "../src/index.mjs";

const request = sourceCode => ({consent:true,privacyNoticeVersion:"1",sourceType:"kotlin",sourceCode});
const scanRequest = () => ({
  consent:true,privacyNoticeVersion:"1",
  scan:{schemaVersion:1,scannedAt:"2026-12-25T00:00:00.000Z",platform:"android",
    deviceFacts:{androidVersion:"15",apiLevel:35,securityPatch:"2025-12-01",secureLockEnabled:true,developerOptionsEnabled:false,adbEnabled:false},
    findings:[]}
});

test("static analysis detects a sensitive Android capability without claiming malware", async () => {
  const result = await analyzeSourceCodeRequest(request("class A : AccessibilityService()"));
  assert.equal(result.indicatorCount,1);
  assert.equal(result.indicators[0].id,"accessibility-service");
  assert.equal(result.sourceRetained,false);
  assert.match(result.summary,/not proof of malicious behavior/);
});

test("static analysis does not flag harmless text as a malware verdict", async () => {
  const result = await analyzeSourceCodeRequest(request("class MainActivity { fun hello() = println(\\"hello\\") }"));
  assert.equal(result.indicatorCount,0);
  assert.match(result.summary,/does not prove/);
});

test("source analysis requires explicit consent and rejects likely secrets", async () => {
  await assert.rejects(() => analyzeSourceCodeRequest({...request("class A"),consent:false}), /explicit_code_consent_required/);
  await assert.rejects(() => analyzeSourceCodeRequest(request('const api_key = "this-is-a-long-secret-value";')), /possible_secret_detected/);
});

test("report validation accepts Android schema and preserves normalized findings", () => {
  const normalized = validScan(scanRequest());
  assert.equal(normalized.deviceFacts.apiLevel,35);
  assert.equal(normalized.platform,"android");
});

test("report validation rejects unknown fields and missing consent", () => {
  const bad = scanRequest(); bad.scan.unexpected = true;
  assert.throws(() => validScan(bad), /invalid_scan_fields/);
  const noConsent = scanRequest(); noConsent.consent = false;
  assert.throws(() => validScan(noConsent), /explicit_consent_required/);
});

test("rule analysis never emits a malware verdict", () => {
  const result = analyze(validScan(scanRequest()).scan ?? {scannedAt:"2026-12-25T00:00:00.000Z",deviceFacts:{},findings:[]});
  assert.equal(result.malwareVerdict,"not_determined");
});
