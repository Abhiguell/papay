// Security Lab - File Integrity Monitoring
import {
  $, icon, toast, escapeHtml, openSheet, setBusy, lab, initLabPage, tile, emptyPanel, feedItem, status,
  sessionPicker, fmtNum, fmtTime, shortHash,
} from "./core.js";

const SUSPICIOUS = new Set(["integrity_violation", "lock_marker_detected", "mass_modification", "file_missing"]);

export function init() {
  return initLabPage("lab-monitoring", async (root) => {
    root.innerHTML = `<section class="panel" id="picker"></section><div id="view" class="lab-root"></div>`;
    await sessionPicker($("#picker", root), (s) => load($("#view", root), s));
  });
}

async function load(view, session) {
  view.innerHTML = `<section class="panel"><p class="muted">Loading...</p></section>`;
  const [{ session: s }, { documents }, integrity, { events }] = await Promise.all([
    lab.get(`/sessions/${session.id}`),
    lab.get(`/sessions/${session.id}/documents`),
    lab.get(`/sessions/${session.id}/integrity`),
    lab.get(`/sessions/${session.id}/events?limit=400`),
  ]);
  const latest = new Map(integrity.latest.map((r) => [r.document_id, r]));
  const counts = { match: 0, mismatch: 0, missing: 0 };
  integrity.latest.forEach((r) => { counts[r.result] += 1; });
  const suspicious = events.filter((e) => SUSPICIOUS.has(e.event_type)).reverse();

  view.innerHTML = `
    <section class="tiles tiles--4">
      ${tile("Monitored files", fmtNum(documents.length), "file-text")}
      ${tile("Hash matches", integrity.latest.length ? fmtNum(counts.match) : "-", "circle-check", "Latest scan")}
      ${tile("Hash mismatches", integrity.latest.length ? fmtNum(counts.mismatch) : "-", "circle-x", "Latest scan")}
      ${tile("Missing files", integrity.latest.length ? fmtNum(counts.missing) : "-", "triangle-alert", "Latest scan")}
    </section>

    <section class="panel">
      <div class="panel-head">
        <div><h2>Synthetic financial documents</h2><p>Baseline SHA-256 recorded at generation, compared with the file on disk.</p></div>
        <div class="panel-actions"><button type="button" class="btn btn-primary btn-sm" id="scan" ${s.state === "created" ? "disabled" : ""}>${icon("refresh-cw", 16)} Run integrity scan</button></div>
      </div>
      ${documents.length ? `<div class="table-wrap"><table class="lab-table">
        <thead><tr><th>File</th><th>Type</th><th>Sensitivity</th><th>Status</th><th>Baseline SHA-256</th><th>Current SHA-256</th><th>Integrity</th></tr></thead>
        <tbody>${documents.map((d) => {
          const r = latest.get(d.id);
          return `<tr class="is-clickable" data-doc="${d.id}" tabindex="0">
            <td class="mono">${escapeHtml(d.filename)}</td><td>${escapeHtml(d.doc_type.replace("_", " "))}</td>
            <td>${d.sensitivity ? status(d.sensitivity === "high" ? "high" : d.sensitivity === "medium" ? "medium" : "low", d.sensitivity) : '<span class="muted">-</span>'}</td>
            <td>${status(d.status)}</td>
            <td class="hash" title="${d.original_sha256}">${shortHash(d.original_sha256)}</td>
            <td class="hash" title="${d.current_sha256}">${shortHash(d.current_sha256)}</td>
            <td>${r ? status(r.result) : '<span class="muted">Not scanned</span>'}</td></tr>`;
        }).join("")}</tbody></table></div>`
        : emptyPanel("file-text", "No documents yet", "Run the Generate step on the Overview page.")}
    </section>

    <div class="lab-grid lab-grid--2">
      <section class="panel">
        <div class="panel-head"><h2>Suspicious modifications</h2><p>${fmtNum(suspicious.length)} recorded</p></div>
        <div class="feed timeline">${suspicious.length ? suspicious.slice(0, 60).map((e) => feedItem(e)).join("") : emptyPanel("shield-check", "Nothing suspicious", "No integrity violations have been recorded for this session.")}</div>
      </section>
      <section class="panel">
        <div class="panel-head"><h2>Scan history</h2></div>
        ${integrity.scans.length ? `<div class="table-wrap"><table class="lab-table">
          <thead><tr><th>Scanned</th><th class="num">Files</th><th class="num">Match</th><th class="num">Mismatch</th><th class="num">Missing</th></tr></thead>
          <tbody>${integrity.scans.map((sc) => `<tr><td>${fmtTime(sc.scanned_at)}</td><td class="num">${fmtNum(sc.total)}</td>
            <td class="num">${fmtNum(sc.matched)}</td><td class="num">${fmtNum(sc.mismatched)}</td><td class="num">${fmtNum(sc.missing)}</td></tr>`).join("")}</tbody></table></div>`
          : emptyPanel("clock", "No scans yet", "Run an integrity scan to compare hashes.")}
      </section>
    </div>`;

  $("#scan", view)?.addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    setBusy(btn, true, "Scanning...");
    try {
      const r = await lab.post(`/sessions/${s.id}/scan`);
      toast(r.mismatched || r.missing
        ? `${r.mismatched} mismatched, ${r.missing} missing of ${r.total} files`
        : `All ${r.total} files match their baseline`, r.mismatched || r.missing ? "error" : "success");
    } catch (err) {
      toast(err.message, "error");
    }
    load(view, s);
  });

  const openDoc = async (id) => {
    try {
      const p = await lab.get(`/sessions/${s.id}/documents/${id}`);
      const d = p.document;
      const same = p.sha256 === d.original_sha256;
      openSheet({
        title: d.filename,
        wide: true,
        body: `<dl class="kv">
            <div><dt>Status</dt><dd>${status(d.status)}</dd></div>
            <div><dt>Type</dt><dd>${escapeHtml(d.doc_type.replace("_", " "))}</dd></div>
            <div><dt>Size</dt><dd>${fmtNum(d.size_bytes)} bytes</dd></div>
            <div><dt>Integrity</dt><dd>${status(same ? "match" : "mismatch")}</dd></div>
          </dl>
          <p class="field-hint" style="margin-top:12px">Baseline <span class="hash">${escapeHtml(d.original_sha256)}</span></p>
          <p class="field-hint">On disk <span class="hash">${escapeHtml(p.sha256 || "missing")}</span></p>
          <pre class="doc-preview">${escapeHtml(p.preview)}${p.truncated ? "\n…" : ""}</pre>`,
      });
    } catch (err) {
      toast(err.message, "error");
    }
  };
  view.querySelector("tbody")?.addEventListener("click", (e) => {
    const row = e.target.closest("[data-doc]");
    if (row) openDoc(row.dataset.doc);
  });
  view.querySelector("tbody")?.addEventListener("keydown", (e) => {
    const row = e.target.closest("[data-doc]");
    if (row && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openDoc(row.dataset.doc); }
  });
}
