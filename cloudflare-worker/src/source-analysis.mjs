const sourceTypes = new Set(["java","kotlin","javascript","typescript","smali","manifest_xml"]);
const rules = [
  {id:"dynamic-code-loading",title:"Dynamic code loading API",category:"dynamic_code_loading",severity:"medium",confidence:"medium",patterns:[/\bDexClassLoader\b/g,/\bInMemoryDexClassLoader\b/g,/\bPathClassLoader\b/g],explanation:"The source references APIs that can load code dynamically. This can be legitimate, but it deserves review because the loaded code may not be present in the original package.",recommendation:"Verify where the loaded code comes from, how it is authenticated, and whether the feature is required."},
  {id:"process-execution",title:"Process execution API",category:"process_execution",severity:"medium",confidence:"medium",patterns:[/\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(/g,/\bnew\s+ProcessBuilder\s*\(/g],explanation:"The source references an API that can start another process. Its purpose and inputs need context.",recommendation:"Review the exact command construction and ensure it cannot be influenced by untrusted input."},
  {id:"accessibility-service",title:"Accessibility service capability",category:"accessibility_service",severity:"medium",confidence:"high",patterns:[/\bAccessibilityService\b/g,/BIND_ACCESSIBILITY_SERVICE/g],explanation:"The source references Android accessibility-service capability. Accessibility services can access sensitive interface information when enabled by the user.",recommendation:"Confirm that accessibility is essential to the app's stated function and explain its use clearly to the user."},
  {id:"device-admin",title:"Device administrator capability",category:"device_admin",severity:"medium",confidence:"high",patterns:[/\bDeviceAdminReceiver\b/g,/BIND_DEVICE_ADMIN/g],explanation:"The source references device-administration capability. Legitimate management and security apps may use it.",recommendation:"Check why device-admin access is needed and ensure users can understand and revoke it."},
  {id:"sms-capability",title:"SMS access or sending capability",category:"sms_capability",severity:"medium",confidence:"medium",patterns:[/\bSmsManager\b/g,/android\.permission\.(?:READ_SMS|RECEIVE_SMS|SEND_SMS)\b/g],explanation:"The source references sensitive SMS APIs or permissions. This can be legitimate for messaging apps but requires a clear reason.",recommendation:"Check whether SMS access is essential and avoid requesting permissions unrelated to the app's core function."},
  {id:"screen-capture",title:"Screen capture capability",category:"screen_capture",severity:"medium",confidence:"medium",patterns:[/\bMediaProjectionManager\b/g,/\bMediaProjection\b/g],explanation:"The source references Android screen-capture APIs. Capture still depends on Android's user-consent flow.",recommendation:"Verify that capture is initiated transparently and only after the user grants Android's system prompt."},
  {id:"package-installation",title:"Package installation capability",category:"package_installation",severity:"medium",confidence:"medium",patterns:[/REQUEST_INSTALL_PACKAGES/g,/\bPackageInstaller\b/g],explanation:"The source references package-installation capability. This can be used by app stores or device-management tools.",recommendation:"Confirm the app has a legitimate install workflow and does not mislead users about what is being installed."},
  {id:"webview-bridge",title:"WebView JavaScript bridge",category:"webview_bridge",severity:"low",confidence:"medium",patterns:[/\baddJavascriptInterface\s*\(/g],explanation:"The source references a JavaScript bridge between WebView content and native app code. Risk depends on which pages can access the bridge.",recommendation:"Restrict the bridge to trusted content and review which native methods are exposed."},
  {id:"reflection",title:"Reflection-based access",category:"reflection",severity:"info",confidence:"low",patterns:[/\bClass\s*\.\s*forName\s*\(/g,/\bMethod\s*\.\s*invoke\s*\(/g],explanation:"The source references reflection. This is common in frameworks and libraries and is not inherently suspicious.",recommendation:"Review the target classes and methods only when other evidence gives a reason to investigate further."}
];
function fail(code) { throw Object.assign(new Error(code), { status: 400 }); }
function countPattern(text, pattern) {
  const matcher = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : pattern.flags + "g");
  let count = 0;
  while (matcher.exec(text) !== null) count++;
  return count;
}
export async function analyzeSourceCodeRequest(body) {
  const allowed = new Set(["consent","privacyNoticeVersion","sourceType","sourceCode"]);
  if (!body || typeof body !== "object" || Array.isArray(body) ||
      Object.keys(body).length !== allowed.size || Object.keys(body).some(key => !allowed.has(key))) fail("invalid_code_request_fields");
  if (body.consent !== true || body.privacyNoticeVersion !== "1") fail("explicit_code_consent_required");
  if (!sourceTypes.has(body.sourceType)) fail("unsupported_source_type");
  if (typeof body.sourceCode !== "string" || !body.sourceCode.trim()) fail("empty_source_code");
  const sourceBytes = new TextEncoder().encode(body.sourceCode).length;
  if (sourceBytes > 48 * 1024) throw Object.assign(new Error("source_code_too_large"), { status: 413 });
  const possibleSecrets = [
    /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/i,
    /\b(?:api[_-]?key|client[_-]?secret|password|access[_-]?token)\b\s*[:=]\s*["'][^"']{12,}["']/i
  ];
  if (possibleSecrets.some(pattern => pattern.test(body.sourceCode))) fail("possible_secret_detected_remove_before_upload");
  const indicators = [];
  for (const rule of rules) {
    const matchCount = rule.patterns.reduce((sum, pattern) => sum + countPattern(body.sourceCode, pattern), 0);
    if (matchCount) indicators.push({id:rule.id,title:rule.title,category:rule.category,severity:rule.severity,confidence:rule.confidence,matchCount,explanation:rule.explanation,recommendation:rule.recommendation});
  }
  const sourceSha256 = [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body.sourceCode)))].map(v=>v.toString(16).padStart(2,"0")).join("");
  return {
    analysisVersion:"0.1.0",mode:"static_source_rules",sourceType:body.sourceType,sourceBytes,sourceSha256,sourceRetained:false,
    indicatorCount:indicators.length,indicators,
    summary:indicators.length===0
      ?"No configured indicators were found in this text. This does not prove the source or app is safe."
      :"Configured capabilities were referenced in this source. Review each indicator in context; matches are not proof of malicious behavior."
  };
}
