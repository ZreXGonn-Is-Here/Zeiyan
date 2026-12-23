const severityWeight = { info: 0, low: 5, medium: 15, high: 30, critical: 40 };
const confidenceFactor = { low: 0.4, medium: 0.7, high: 1 };

const recommendations = {
  patch: "Check whether the phone manufacturer has a newer official Android security update. Patch age alone does not prove compromise.",
  screen_lock: "Consider enabling a secure screen lock and reviewing the device's lock-screen privacy settings.",
  developer_options: "Developer options are not malware. Review the options you changed and turn off settings you do not need.",
  adb: "USB debugging increases access when an authorized computer is connected. Turn it off when you are not actively using it.",
  app_permission: "Review the app's purpose and whether the permission is necessary. A sensitive permission alone is not proof of malicious behavior.",
  file_metadata: "Metadata-only inspection cannot determine whether a file is malicious. Compare a user-selected file hash against a trusted, current source before drawing conclusions.",
  other: "Review the evidence and verify it with a trusted source before taking action."
};

function addDerivedFinding(findings, scan, category, finding) {
  if (findings.some((item) => item.category === category)) return;
  findings.push(finding);
}

export function analyzeNormalizedScan(scan) {
  const findings = scan.findings.map((item) => ({
    ...item,
    origin: "submitted_local_finding",
    recommendation: recommendations[item.category]
  }));

  const facts = scan.deviceFacts || {};
  if (facts.secureLockEnabled === false) {
    addDerivedFinding(findings, scan, "screen_lock", {
      id: "server-screen-lock",
      category: "screen_lock",
      severity: "medium",
      title: "Secure screen lock is not enabled",
      summary: "Android posture data reports that a secure screen lock is not configured.",
      confidence: "high",
      source: "server_rule",
      origin: "server_rule",
      recommendation: recommendations.screen_lock
    });
  }

  if (facts.adbEnabled === true) {
    addDerivedFinding(findings, scan, "adb", {
      id: "server-adb",
      category: "adb",
      severity: "medium",
      title: "USB debugging is enabled",
      summary: "Android posture data reports USB debugging as enabled. This is a configuration risk to review, not proof of malware.",
      confidence: "high",
      source: "server_rule",
      origin: "server_rule",
      recommendation: recommendations.adb
    });
  }

  if (facts.developerOptionsEnabled === true) {
    addDerivedFinding(findings, scan, "developer_options", {
      id: "server-developer-options",
      category: "developer_options",
      severity: "info",
      title: "Developer options are enabled",
      summary: "Developer options being enabled is not itself evidence of malicious activity.",
      confidence: "high",
      source: "server_rule",
      origin: "server_rule",
      recommendation: recommendations.developer_options
    });
  }

  if (facts.securityPatch) {
    const patchTime = Date.parse(facts.securityPatch + "T00:00:00.000Z");
    const scanTime = Date.parse(scan.scannedAt);
    const ageDays = Math.floor((scanTime - patchTime) / 86_400_000);
    if (Number.isFinite(patchTime) && ageDays >= 180 && !findings.some((item) => item.category === "patch")) {
      const staleSeverity = ageDays >= 365 ? "high" : "medium";
      findings.push({
        id: "server-patch-age",
        category: "patch",
        severity: staleSeverity,
        title: "Security patch may be outdated",
        summary: "The reported patch date is " + ageDays + " days before this scan. Manufacturer release schedules vary.",
        confidence: "medium",
        source: "server_rule",
        origin: "server_rule",
        recommendation: recommendations.patch
      });
    }
  }

  const rawScore = findings.reduce((total, finding) => {
    return total + severityWeight[finding.severity] * confidenceFactor[finding.confidence];
  }, 0);
  const riskScore = Math.min(100, Math.round(rawScore));
  const riskBand = riskScore >= 60 ? "high" : riskScore >= 30 ? "moderate" : riskScore > 0 ? "low" : "no_flagged_signals";

  let summary;
  if (riskBand === "no_flagged_signals") {
    summary = "No weighted risk signals were submitted or derived. This does not prove the device is malware-free.";
  } else {
    summary = "ZEIYAN found signals that may deserve review. This score prioritizes attention; it is not a probability or a malware verdict.";
  }

  return {
    analysisVersion: "0.1.0",
    mode: "deterministic_rules",
    riskScore,
    riskBand,
    signalCount: findings.length,
    malwareVerdict: "not_determined",
    summary,
    findings
  };
}
