// Security Lab - Recovery Center
import {
  $, $$, icon, toast, escapeHtml, setBusy, lab, initLabPage, tile, emptyPanel, status, runStep,
  sessionPicker, fmtNum, fmtPct, fmtTime, shortHash, STATE_LABEL,
} from "./core.js";

export function init() {
  return initLabPage("lab-recovery", async (root) => {
    root.innerHTML = `<section class="panel" id="picker"></section><div id="view" class="lab-root"></div>`;
    await sessionPicker($("#picker", root), (s) => load($("#view", root), s.id));
  });
}

async function load(view, sessionId) {
  const [{ session: s }, { backups }, { records }] = await Promise.all([
    lab.get(`/sessions/${sessionId}`),
    lab.get(`/backups?session_id=${sessionId}`),
    lab.get(`/sessions/${sessionId}/recovery`),
  ]);
  const restored = records.filter((r) => r.result === "restored").length;
  const rate = records.length ? restored / records.length : null;
  const canRecover = s.state === "notified";
  const hint = s.state === "recovered" ? "Recovery has been completed for this session."
    : canRecover ? (backups.length ? "Ready to restore from the latest backup." : "No backup exists. Recovery will fail, which is the lesson of this scenario.")
      : `Recovery becomes available after the incident is raised (current state: ${STATE_LABEL[s.state]}).`;

  view.innerHTML = `
    <section class="tiles tiles--4">
      ${tile("Backups", fmtNum(backups.length), "archive", backups[0] ? `Latest ${fmtTime(backups[0].created_at)}` : "None taken")}
      ${tile("Files restored", records.length ? fmtNum(restored) : "-", "circle-check", records.length ? `of ${fmtNum(records.length)}` : "")}
      ${tile("Recovery success", fmtPct(rate), "rotate-ccw")}
      ${tile("Session state", escapeHtml(STATE_LABEL[s.state]), "flask-conical")}
    </section>

    <div class="lab-grid lab-grid--main">
      <section class="panel">
        <div class="panel-head"><div><h2>Available backups</h2><p>Copies taken before the simulated attack, with per-file SHA-256.</p></div>
          ${s.backup_allowed ? `<button type="button" class="btn btn-soft btn-sm" data-step="backup">${icon("archive", 14)} Create backup</button>` : ""}</div>
        ${backups.length ? `<div class="table-wrap"><table class="lab-table">
          <thead><tr><th>Backup</th><th>Created</th><th class="num">Files</th><th class="num">Size</th><th>Integrity</th><th></th></tr></thead>
          <tbody>${backups.map((b) => `<tr><td class="mono">${b.id.slice(0, 8)}</td><td>${fmtTime(b.created_at)}</td>
            <td class="num">${fmtNum(b.file_count)}</td><td class="num">${fmtNum(b.total_bytes)} B</td>
            <td>${status(b.verification_status)}${b.verified_at ? `<span class="feed-meta">${fmtTime(b.verified_at)}</span>` : ""}</td>
            <td><button type="button" class="btn btn-ghost btn-sm" data-verify="${b.id}">${icon("shield-check", 14)} Verify</button></td></tr>`).join("")}</tbody></table></div>`
          : emptyPanel("archive", "No backups", s.backup_allowed ? "Create a backup before the simulated attack runs." : "This session has no backup. Start a new session and back up after generating documents.")}
      </section>
      <section class="panel">
        <div class="panel-head"><h2>Restore synthetic documents</h2></div>
        <p class="muted" style="font-size:14px">${escapeHtml(hint)}</p>
        <div class="panel-actions" style="margin-top:14px">
          <button type="button" class="btn btn-primary" data-step="recover" ${canRecover ? "" : "disabled"}>${icon("rotate-ccw", 16)} Start recovery</button>
        </div>
        <p class="field-hint" style="margin-top:12px">Recovery verifies the backup first, restores each file, then compares the restored SHA-256 with the original baseline.</p>
      </section>
    </div>

    <section class="panel">
      <div class="panel-head"><div><h2>Recovery results</h2><p>Original versus restored SHA-256 for every document.</p></div></div>
      ${records.length ? `<div class="table-wrap"><table class="lab-table">
        <thead><tr><th>File</th><th>Restored by</th><th>Original SHA-256</th><th>Restored SHA-256</th><th>Result</th><th>Time</th></tr></thead>
        <tbody>${records.map((r) => `<tr><td class="mono">${escapeHtml(r.filename)}</td>
          <td>${r.source === "decryptor" ? "Attacker's decryptor" : "Backup"}</td>
          <td class="hash" title="${r.original_sha256}">${shortHash(r.original_sha256)}</td>
          <td class="hash" title="${r.restored_sha256 || ""}">${shortHash(r.restored_sha256)}</td>
          <td>${status(r.result)}</td><td>${fmtTime(r.created_at)}</td></tr>`).join("")}</tbody></table></div>`
        : emptyPanel("rotate-ccw", "No recovery yet", "Results appear here after recovery runs.")}
    </section>`;

  $$("[data-step]", view).forEach((btn) => btn.addEventListener("click", async () => {
    try { await runStep(s, btn.dataset.step, btn); } catch { return; }
    load(view, sessionId);
  }));
  $$("[data-verify]", view).forEach((btn) => btn.addEventListener("click", async () => {
    setBusy(btn, true, "Verifying...");
    try {
      const r = await lab.post(`/backups/${btn.dataset.verify}/verify`);
      toast(r.verified ? "Backup verified: every file hash matches" : "Backup verification failed", r.verified ? "success" : "error");
    } catch (err) {
      toast(err.message, "error");
    }
    load(view, sessionId);
  }));
}
