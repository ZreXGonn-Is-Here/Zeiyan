const categories = new Set(["patch", "screen_lock", "developer_options", "adb", "app_permission", "file_metadata", "other"]);
const severities = new Set(["info", "low", "medium", "high", "critical"]);
const confidences = new Set(["low", "medium", "high"]);
const sources = new Set(["local_check", "user_selected_file"]);

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exactKeys(value, allowed) {
  return Object.keys(value).every((key) => allowed.has(key));
}

function cleanText(value, maxLength, field) {
  if (typeof value !== "string") throw new Error(field + "_must_be_text");
  const clean = value.replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  if (!clean || clean.length > maxLength) throw new Error(field + "_invalid_length");
  return clean;
}

function optionalBoolean(obj, key) {
  if (obj[key] !== undefined && typeof obj[key] !== "boolean") throw new Error(key + "_must_be_boolean");
  return obj[key];
}

export function normalizeReportPayload(body) {
  if (!isPlainObject(body) || !exactKeys(body, new Set(["consent", "privacyNoticeVersion", "scan"]))) {
    throw new Error("invalid_request_fields");
  }
  if (body.consent !== true || body.privacyNoticeVersion !== "1") throw new Error("explicit_consent_required");

  const scan = body.scan;
  if (!isPlainObject(scan) || !exactKeys(scan, new Set(["schemaVersion", "scannedAt", "platform", "deviceFacts", "findings"]))) {
    throw new Error("invalid_scan_fields");
  }
  if (scan.schemaVersion !== 1 || scan.platform !== "android") throw new Error("unsupported_scan_schema");
  if (typeof scan.scannedAt !== "string" || Number.isNaN(Date.parse(scan.scannedAt)) || !/^\d{4}-\d{2}-\d{2}T/.test(scan.scannedAt)) {
    throw new Error("invalid_scanned_at");
  }

  const facts = scan.deviceFacts ?? {};
  if (!isPlainObject(facts) || !exactKeys(facts, new Set(["androidVersion", "apiLevel", "securityPatch", "secureLockEnabled", "developerOptionsEnabled", "adbEnabled"]))) {
    throw new Error("invalid_device_facts");
  }
  const normalizedFacts = {};
  if (facts.androidVersion !== undefined) normalizedFacts.androidVersion = cleanText(facts.androidVersion, 20, "android_version");
  if (facts.apiLevel !== undefined) {
    if (!Number.isInteger(facts.apiLevel) || facts.apiLevel < 21 || facts.apiLevel > 50) throw new Error("invalid_api_level");
    normalizedFacts.apiLevel = facts.apiLevel;
  }
  if (facts.securityPatch !== undefined) {
    if (typeof facts.securityPatch !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(facts.securityPatch)) throw new Error("invalid_security_patch");
    normalizedFacts.securityPatch = facts.securityPatch;
  }
  for (const key of ["secureLockEnabled", "developerOptionsEnabled", "adbEnabled"]) {
    const value = optionalBoolean(facts, key);
    if (value !== undefined) normalizedFacts[key] = value;
  }

  if (!Array.isArray(scan.findings) || scan.findings.length > 100) throw new Error("invalid_findings_count");
  const findings = scan.findings.map((finding) => {
    const allowed = new Set(["id", "category", "severity", "title", "summary", "confidence", "source"]);
    if (!isPlainObject(finding) || !exactKeys(finding, allowed) || Object.keys(finding).length !== allowed.size) throw new Error("invalid_finding_fields");
    if (typeof finding.id !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(finding.id)) throw new Error("invalid_finding_id");
    if (!categories.has(finding.category)) throw new Error("invalid_finding_category");
    if (!severities.has(finding.severity)) throw new Error("invalid_finding_severity");
    if (!confidences.has(finding.confidence)) throw new Error("invalid_finding_confidence");
    if (!sources.has(finding.source)) throw new Error("invalid_finding_source");
    return {
      id: finding.id,
      category: finding.category,
      severity: finding.severity,
      title: cleanText(finding.title, 100, "finding_title"),
      summary: cleanText(finding.summary, 600, "finding_summary"),
      confidence: finding.confidence,
      source: finding.source
    };
  });

  return {
    schemaVersion: 1,
    scannedAt: new Date(scan.scannedAt).toISOString(),
    platform: "android",
    deviceFacts: normalizedFacts,
    findings
  };
}
