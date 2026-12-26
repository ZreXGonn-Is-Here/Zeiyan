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
  const result = await analyzeSourceCodeRequest(request("class MainActivity { fun hello() = println(hello) }"));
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
  const normalized = validScan(scanRequest());
  const result = analyze(normalized);
  assert.equal(result.malwareVerdict,"not_determined");
});


import { generateGeminiReply } from "../src/gemini-client.mjs";

function mockGeminiResponse(status, payload) {
  return new Response(JSON.stringify(payload), {status,headers:{"content-type":"application/json"}});
}
const candidate = text => ({candidates:[{content:{parts:[{text}]}}]});

test("Gemini returns the primary model response", async () => {
  const calls=[];
  const fetchImpl=async url=>{calls.push(String(url));return mockGeminiResponse(200,candidate("ZEIYAN aktif."));};
  const result=await generateGeminiReply(
    {GEMINI_API_KEY:"test-key",GEMINI_MODEL:"gemini-test-primary"},
    {messages:[{role:"user",content:"Halo"}],context:""},
    "test-primary",{fetchImpl}
  );
  assert.equal(result.reply,"ZEIYAN aktif.");
  assert.equal(result.model,"gemini-test-primary");
  assert.equal(result.fallbackUsed,false);
  assert.equal(calls.length,1);
});

test("Gemini retries transient 503 and discovers an accessible fallback", async () => {
  const calls=[];
  const fetchImpl=async url=>{
    const target=String(url);calls.push(target);
    if(target.endsWith("/models/gemini-primary:generateContent")) return mockGeminiResponse(503,{error:{message:"busy"}});
    if(target.endsWith("/models")) return mockGeminiResponse(200,{models:[
      {name:"models/gemini-fallback",supportedGenerationMethods:["generateContent"]},
      {name:"models/gemini-embedding",supportedGenerationMethods:["embedContent"]}
    ]});
    if(target.endsWith("/models/gemini-fallback:generateContent")) return mockGeminiResponse(200,candidate("Balasan cadangan."));
    throw new Error("Unexpected URL "+target);
  };
  const result=await generateGeminiReply(
    {GEMINI_API_KEY:"test-key",GEMINI_MODEL:"gemini-primary"},
    {messages:[{role:"user",content:"Halo"}],context:""},
    "test-fallback",{fetchImpl}
  );
  assert.equal(result.reply,"Balasan cadangan.");
  assert.equal(result.model,"gemini-fallback");
  assert.equal(result.fallbackUsed,true);
  assert.equal(calls.filter(url=>url.endsWith("/models/gemini-primary:generateContent")).length,2);
  assert.equal(calls.some(url=>url.endsWith("/models/gemini-embedding:generateContent")),false);
});

test("Gemini does not retry invalid requests or expose upstream details", async () => {
  let calls=0;
  const fetchImpl=async()=>{calls++;return mockGeminiResponse(400,{error:{message:"private provider detail"}});};
  await assert.rejects(
    ()=>generateGeminiReply(
      {GEMINI_API_KEY:"test-key",GEMINI_MODEL:"gemini-invalid"},
      {messages:[{role:"user",content:"Halo"}],context:""},
      "test-invalid",{fetchImpl}
    ),
    error=>error.message==="ai_provider_bad_request"&&error.status===400
  );
  assert.equal(calls,1);
});

test("Gemini does not attempt models that models.list says cannot generate content", async () => {
  const calls=[];
  const fetchImpl=async url=>{
    const target=String(url);calls.push(target);
    if(target.endsWith("/models")) return mockGeminiResponse(200,{models:[
      {name:"models/gemini-embed-only",supportedGenerationMethods:["embedContent"]}
    ]});
    return mockGeminiResponse(503,{error:{message:"busy"}});
  };
  await assert.rejects(
    ()=>generateGeminiReply(
      {GEMINI_API_KEY:"test-key",GEMINI_MODEL:"gemini-not-available"},
      {messages:[{role:"user",content:"Halo"}],context:""},
      "test-empty-fallback",{fetchImpl}
    ),
    error=>error.message==="ai_provider_temporarily_unavailable"
  );
  assert.equal(calls.filter(url=>url.endsWith("/models/gemini-embed-only:generateContent")).length,0);
});
