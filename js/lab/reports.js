// Security Lab - Security Reports (incident, integrity, detection, recovery) + exports
import {
  $, $$, icon, toast, escapeHtml, setBusy, lab, initLabPage, tile, emptyPanel, status, sessionPicker,
  fmtNum, fmtPct, fmtTime, fmtRansom, STATE_LABEL,
} from "./core.js";
import { barList } from "./charts.js";

// Short labels: they sit in the chart's 78px category gutter.
const TYPE_LABEL = {
  integrity_violation: "Hash mismatch",
  lock_marker_detected: "Lock marker",
  mass_modification: "Mass change",
  file_missing: "Missing file",
};

export function init() {
  return initLabPage("lab-reports", async (root) => {
    root.innerHTML = `
      <section class="panel">
        <div class="panel-head"><div><h2>All sessions</h2><p>Summary of every simulation in this lab.</p></div>
          <div class="panel-actions">
            <button type="button" class="btn btn-ghost btn-sm" data-dl="/reports/summary.json" data-name="papay-lab-summary.json">${icon("download", 14)} Summary JSON</button>
            <button type="button" class="btn btn-ghost btn-sm" data-dl="/reports/summary.csv" data-name="papay-lab-summary.csv">${icon("download", 14)} Summary CSV</button>
          </div></div>
        <div id="picker"></div>
      </section>
      <div id="view" class="lab-root"></div>`;
    bindDownloads(root);
    await sessionPicker($("#picker", root), (s) => load($("#view", root), s.id));
  });
}

function bindDownloads(scope) {
  $$("[data-dl]", scope).forEach((btn) => btn.addEventListener("click", async () => {
    setBusy(btn, true, "Exporting...");
    try {
      await lab.download(btn.dataset.dl, btn.dataset.name);
    } catch (err) {
      toast(err.message, "error");
    }
    setBusy(btn, false);
  }));
}

async function load(view, sessionId) {
  const r = await lab.get(`/reports/${sessionId}.json`);
  const s = r.session;
  const det = r.detection_statistics;
  const rec = r.recovery;
  const latest = r.file_integrity.latest;
  const counts = { match: 0, mismatch: 0, missing: 0 };
  latest.forEach((x) => { counts[x.result] += 1; });
  const incident = r.incident_summary[0];
  const short = s.id.slice(0, 8);

  view.innerHTML = `
    <section class="panel">
      <div class="panel-head"><div><h2>${escapeHtml(s.name)}</h2><p>${escapeHtml(STATE_LABEL[s.state])} · generated ${fmtTime(r.generated_at)}</p></div>
        <div class="panel-actions">
          <button type="button" class="btn btn-primary btn-sm" data-dl="/reports/${s.id}.json?download=1" data-name="papay-lab-${short}.json">${icon("download", 14)} Full report JSON</button>
          <button type="button" class="btn btn-ghost btn-sm" data-dl="/reports/${s.id}/documents.csv" data-name="papay-lab-${short}-documents.csv">${icon("download", 14)} Documents CSV</button>
          <button type="button" class="btn btn-ghost btn-sm" data-dl="/reports/${s.id}/events.csv" data-name="papay-lab-${short}-events.csv">${icon("download", 14)} Events CSV</button>
        </div></div>
      <p class="field-hint">${escapeHtml(r.disclaimer)}</p>
    </section>

    <section class="tiles tiles--4">
      ${tile("Detections", fmtNum(det.total), "activity")}
      ${tile("Files affected", fmtNum(s.stats.locked + s.stats.restored + s.stats.unrecoverable), "file-lock", `of ${fmtNum(s.stats.documents)} documents`)}
      ${tile("Recovery success", fmtPct(rec.success_rate), "rotate-ccw", rec.attempted ? `${fmtNum(rec.restored)} of ${fmtNum(rec.attempted)} restored` : "Not attempted")}
      ${tile("Fictional payments", fmtNum(r.mock_payments.length), "banknote", "Did not affect recovery")}
    </section>

    <div class="lab-grid lab-grid--2">
      <section class="panel">
        <div class="panel-head"><h2>Incident summary</h2></div>
        ${incident ? `<dl class="detail-list">
          <div><dt>Status</dt><dd>${status(incident.status)}</dd></div>
          <div><dt>Severity</dt><dd>${status(incident.severity)}</dd></div>
          <div><dt>Opened</dt><dd>${fmtTime(incident.opened_at)}</dd></div>
          <div><dt>Resolved</dt><dd>${fmtTime(incident.resolved_at)}</dd></div>
          <div><dt>Affected files</dt><dd>${fmtNum(incident.affected_files)}</dd></div>
        </dl><p style="margin-top:10px;font-size:13.5px">${escapeHtml(incident.summary)}</p>`
          : emptyPanel("shield-check", "No incident", "This session has not reached the notification stage.")}
      </section>
      <section class="panel" id="det-chart"></section>
    </div>

    <div class="lab-grid lab-grid--2">
      <section class="panel">
        <div class="panel-head"><h2>Initial access</h2></div>
        ${r.initial_access ? `<p style="font-size:14px"><strong>${escapeHtml(r.initial_access.label)}</strong> · ${escapeHtml(r.initial_access.summary)}</p>
          <p class="field-hint" style="margin-top:10px">Recommended preventive controls</p>
          <ul class="access-list">${r.initial_access.controls.map((c) => `<li>${escapeHtml(c)}</li>`).join("")}</ul>`
          : emptyPanel("shield-alert", "Not recorded", "This session predates the Initial access stage.")}
      </section>
      <section class="panel">
        <div class="panel-head"><h2>Pay vs restore</h2></div>
        <dl class="kv">
          <div><dt>Ransom paid</dt><dd>${r.pay_vs_restore.paid ? fmtRansom(r.pay_vs_restore.total_paid) : "No"}</dd></div>
          <div><dt>Restored by decryptor</dt><dd>${fmtNum(r.pay_vs_restore.restored_by_decryptor)}</dd></div>
          <div><dt>Restored from backup</dt><dd>${fmtNum(r.pay_vs_restore.restored_by_backup)}</dd></div>
          <div><dt>Not recovered</dt><dd>${fmtNum(r.pay_vs_restore.not_recovered)}</dd></div>
        </dl>
        ${r.pay_vs_restore.outcomes.length ? `<p class="field-hint" style="margin-top:10px">Attacker response: ${r.pay_vs_restore.outcomes.map((o) => status(o)).join(" ")}</p>` : ""}
        ${r.pay_vs_restore.channels.includes("papay") ? `<p class="field-hint" style="margin-top:6px">Papay payments are reported by the browser and not verified by the lab.</p>` : ""}
      </section>
    </div>

    <div class="lab-grid lab-grid--2">
      <section class="panel">
        <div class="panel-head"><h2>File integrity report</h2><p>${fmtNum(r.file_integrity.scans.length)} scans</p></div>
        ${latest.length ? `<dl class="kv">
          <div><dt>Matching hashes</dt><dd>${fmtNum(counts.match)}</dd></div>
          <div><dt>Mismatched hashes</dt><dd>${fmtNum(counts.mismatch)}</dd></div>
          <div><dt>Missing files</dt><dd>${fmtNum(counts.missing)}</dd></div>
          <div><dt>Last scan</dt><dd>${fmtTime(r.file_integrity.scans[0]?.scanned_at)}</dd></div>
        </dl>` : emptyPanel("file-search", "Not scanned", "Run detection or an integrity scan first.")}
      </section>
      <section class="panel">
        <div class="panel-head"><h2>Recovery results</h2></div>
        ${rec.attempted ? `<dl class="kv">
          <div><dt>Backups</dt><dd>${fmtNum(rec.backups.length)}</dd></div>
          <div><dt>Restored</dt><dd>${fmtNum(rec.restored)}</dd></div>
          <div><dt>Failed</dt><dd>${fmtNum(rec.attempted - rec.restored)}</dd></div>
          <div><dt>Hash verification</dt><dd>${rec.restored === rec.attempted ? status("match", "All match") : status("mismatch", "Incomplete")}</dd></div>
        </dl>` : emptyPanel("rotate-ccw", "No recovery yet", "Recovery results appear after the Recovery step.")}
      </section>
    </div>`;

  barList($("#det-chart", view), {
    title: "Detection statistics",
    seriesLabel: "Detections",
    rows: Object.keys(TYPE_LABEL).map((k) => ({ label: TYPE_LABEL[k], value: det.by_type[k] || 0 })),
    empty: "No detections recorded for this session.",
  });
  bindDownloads(view);
}
