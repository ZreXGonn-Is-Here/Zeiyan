const priority = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const scanCatalog = {
  patch: {
    id: "review_system_updates",
    title: "Periksa pembaruan keamanan resmi",
    reason: "Tanggal security patch yang dilaporkan sudah tertinggal.",
    action: "Buka halaman pembaruan sistem Android dan periksa pembaruan resmi.",
    permission: "none",
    consentRequired: false
  },
  screen_lock: {
    id: "review_screen_lock",
    title: "Tinjau konfigurasi kunci layar",
    reason: "Status kunci layar perlu ditinjau.",
    action: "Periksa pengaturan kunci layar Android.",
    permission: "none",
    consentRequired: false
  },
  adb: {
    id: "review_adb",
    title: "Tinjau status USB debugging",
    reason: "USB debugging dilaporkan aktif.",
    action: "Periksa apakah debugging masih diperlukan dan cabut otorisasi komputer yang tidak dikenal.",
    permission: "none",
    consentRequired: false
  },
  app_permission: {
    id: "inspect_selected_app",
    title: "Tinjau izin aplikasi yang dipilih",
    reason: "Ada temuan terkait izin aplikasi; nama paket dan data privat aplikasi tidak tersedia pada laporan server.",
    action: "Pengguna dapat memilih APK secara manual untuk pemeriksaan statis di perangkat.",
    permission: "user_selected_document",
    consentRequired: true
  },
  file_metadata: {
    id: "review_selected_file",
    title: "Tinjau file yang dipilih",
    reason: "Metadata file tidak cukup untuk menentukan apakah file berbahaya.",
    action: "Pemeriksaan lanjutan hanya dilakukan jika pengguna memilih file secara manual.",
    permission: "user_selected_document",
    consentRequired: true
  }
};

function recommendationFor(finding) {
  return scanCatalog[finding.category] ?? {
    id: "review_evidence",
    title: "Tinjau bukti secara manual",
    reason: "Kategori ini belum memiliki pemeriksaan lanjutan otomatis yang didukung.",
    action: "Baca bukti dan rekomendasi temuan, lalu verifikasi melalui pengaturan atau sumber tepercaya.",
    permission: "none",
    consentRequired: false
  };
}

/**
 * Deterministic analyst/orchestration layer. It never executes scans,
 * requests Android permissions, or treats a heuristic score as a verdict.
 */
export function buildAnalystPlan(scan, analysis) {
  const ordered = [...analysis.findings].sort((a, b) =>
    (priority[b.severity] ?? 0) - (priority[a.severity] ?? 0)
  );

  const seen = new Set();
  const actions = [];
  for (const finding of ordered) {
    const item = recommendationFor(finding);
    if (seen.has(item.id)) continue;
    seen.add(item.id);
    actions.push({
      ...item,
      basedOn: [{ findingId: finding.id, severity: finding.severity }],
      status: item.consentRequired ? "awaiting_user_choice" : "recommended"
    });
  }

  const highPriority = ordered.some((item) =>
    item.severity === "critical" || item.severity === "high"
  );
  const coverage = {
    submittedFindingCount: scan.findings.length,
    analyzedFindingCount: analysis.findings.length,
    deviceFactsAvailable: Object.keys(scan.deviceFacts ?? {}).length,
    limitations: [
      "Server tidak menerima isi privat aplikasi atau seluruh proses perangkat.",
      "Tidak ada pemeriksaan tambahan yang dijalankan otomatis oleh endpoint ini.",
      "Tidak ada verdict malware atau jaminan perangkat aman."
    ]
  };

  return {
    engine: "zeiyan-analyst-rules",
    version: "1.0.0",
    mode: "deterministic_orchestration",
    status: actions.length ? "recommendations_available" : "no_follow_up_indicated",
    attention: highPriority ? "priority_review" : "routine_review",
    summary: actions.length
      ? actions.length + " rekomendasi tindak lanjut disusun berdasarkan bukti yang tersedia."
      : "Belum ada tindak lanjut yang dipicu oleh aturan saat ini. Ini bukan bukti perangkat bebas malware.",
    actions,
    coverage,
    aiProvider: { enabled: false, note: "AI generatif belum terhubung; hasil ini dibuat oleh aturan deterministik." }
  };
}
