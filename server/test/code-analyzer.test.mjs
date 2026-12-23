import test from "node:test";
import assert from "node:assert/strict";
import { analyzeSourceCodeRequest } from "../src/code-analyzer.mjs";

const request = (sourceCode, overrides = {}) => ({
  consent: true,
  privacyNoticeVersion: "1",
  sourceType: "kotlin",
  sourceCode,
  ...overrides
});

test("detects sensitive capabilities without returning raw source", () => {
  const result = analyzeSourceCodeRequest(request(
    "class Helper : AccessibilityService() { val loader = DexClassLoader(path, out, null, loader); }"
  ));
  assert.equal(result.sourceRetained, false);
  assert.equal(result.indicatorCount, 2);
  assert.ok(result.indicators.some((item) => item.category === "accessibility_service"));
  assert.ok(result.indicators.some((item) => item.category === "dynamic_code_loading"));
  assert.equal(Object.hasOwn(result, "sourceCode"), false);
});

test("does not call an ordinary source file safe when no rule matches", () => {
  const result = analyzeSourceCodeRequest(request("fun add(a: Int, b: Int) = a + b"));
  assert.equal(result.indicatorCount, 0);
  assert.match(result.summary, /does not prove/);
});

test("requires explicit consent", () => {
  assert.throws(
    () => analyzeSourceCodeRequest(request("class Main", { consent: false })),
    /explicit_code_consent_required/
  );
});

test("rejects source containing an obvious embedded secret", () => {
  assert.throws(
    () => analyzeSourceCodeRequest(request('val api_key = "THIS_IS_A_DEMO_SECRET_VALUE_12345"')),
    /possible_secret_detected/
  );
});

test("rejects oversized source text", () => {
  assert.throws(
    () => analyzeSourceCodeRequest(request("a".repeat(48 * 1024 + 1))),
    /source_code_too_large/
  );
});

test("rejects unknown source types", () => {
  assert.throws(
    () => analyzeSourceCodeRequest(request("int x = 1;", { sourceType: "binary_apk" })),
    /unsupported_source_type/
  );
});
