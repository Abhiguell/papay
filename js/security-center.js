// Security Center: the user's own security events (simulations) and details.
// Only the signed-in user's rows are ever returned (RLS on security_events).
import { friendlyError } from "./supabase.js";
import { $, emptyState, escapeHtml, formatDateTime, icon, skeletonRows, toast } from "./ui.js";
import {
  acknowledge, factRows, fetchSecurityEvent, fetchSecurityEvents, markDisplayed, severityBadge, simBadge,
  statusLabel, TYPE_LABEL,
} from "./security-events.js";
import { bindRansom, ransomNote } from "./security-alerts.js";

const INCIDENT_RE = /^SIM-\d{4}-\d{3,6}$/;

// Fictional attacker trace (training material). The real attacker identity is
// admin-only and never reaches this page.
function attackerTrace(ind) {
  if (!ind || !ind.alias) return "";
  const rows = [["Alias penyerang", ind.alias], ["Alamat IP", ind.ip], ["Perangkat", ind.device], ["Lokasi", ind.location]]
    .filter(([, v]) => v);
  return `<section class="sc-section" data-attacker-trace><h3>Jejak penyerang (fiktif)</h3>
    <dl class="sc-facts sc-facts--trace">${rows.map(([k, v]) => `<div><dt>${escapeHtml(k)}</dt><dd${k === "Alamat IP" || k === "Alias penyerang" ? ' class="mono"' : ""}>${escapeHtml(v)}</dd></div>`).join("")}</dl>
    <p class="muted small">Jejak ini dibuat untuk latihan. Alamat IP berasal dari rentang khusus dokumentasi dan tidak menunjuk ke perangkat sungguhan. Di dunia nyata, jejak seperti ini dipakai tim keamanan sebagai petunjuk, bukan bukti identitas.</p>
  </section>`;
}

export async function initSecurityCenter(user) {
  const incident = new URLSearchParams(location.search).get("incident");
  if (incident && INCIDENT_RE.test(incident)) return renderDetail(user, incident);
  return renderList();
}

function ackChip(e) {
  return e.acknowledged_at
    ? `<span class="chip-state chip-state--ok">${icon("circle-check", 14)}Dikonfirmasi</span>`
    : `<span class="chip-state chip-state--new">${icon("bell", 14)}Belum dikonfirmasi</span>`;
}

async function renderList() {
  const root = $("#sc-root");
  root.innerHTML = `<div class="card list-card">${skeletonRows(3)}</div>`;
  try {
    const events = await fetchSecurityEvents({ limit: 100 });
    const pending = events.filter((e) => !e.acknowledged_at).length;
    $("#sc-summary").innerHTML = events.length
      ? `${icon(pending ? "shield-alert" : "shield-check", 20)}<span>${pending
          ? `<strong>${pending}</strong> peringatan simulasi belum dikonfirmasi.`
          : "Semua peringatan sudah dikonfirmasi."}</span>`
      : `${icon("shield-check", 20)}<span>Tidak ada peringatan keamanan. Akun Anda aman.</span>`;
    $("#sc-summary").className = `sc-summary ${pending ? "sc-summary--warn" : ""}`;
    root.innerHTML = events.length
      ? `<ul class="sc-list">${events.map((e) => `<li>
          <a class="sc-item card" href="security-center.html?incident=${encodeURIComponent(e.incident_id)}">
            <span class="sc-item-icon sev-bg--${escapeHtml(e.severity)}">${icon(e.simulation_type === "ransomware" ? "file-lock" : "shield-alert", 22)}</span>
            <span class="sc-item-body">
              <span class="sc-item-top">${simBadge()}<span class="mono muted">${escapeHtml(e.incident_id)}</span></span>
              <strong>${escapeHtml(e.title)}</strong>
              <span class="sc-item-meta">${escapeHtml(TYPE_LABEL[e.simulation_type] || e.simulation_type)} · ${severityBadge(e.severity)} · ${escapeHtml(statusLabel(e.status))}</span>
              <span class="sc-item-meta">${escapeHtml(formatDateTime(e.created_at))} · ${ackChip(e)}</span>
            </span>
            ${icon("chevron-right", 20)}
          </a></li>`).join("")}</ul>`
      : `<div class="card">${emptyState("shield-check", "Belum ada event keamanan", "Jika Anda ikut simulasi keamanan, peringatannya akan muncul di sini.")}</div>`;
  } catch (err) {
    root.innerHTML = `<div class="card">${emptyState("circle-alert", "Gagal memuat", friendlyError(err))}</div>`;
  }
}

async function renderDetail(user, incidentId) {
  const root = $("#sc-root");
  $("#sc-summary").hidden = true;
  root.innerHTML = `<div class="card list-card">${skeletonRows(4)}</div>`;
  let e;
  try {
    e = await fetchSecurityEvent(incidentId);
  } catch (err) {
    root.innerHTML = `<div class="card">${emptyState("circle-alert", "Gagal memuat", friendlyError(err))}</div>`;
    return;
  }
  if (!e || e.user_id !== user.id) {
    root.innerHTML = `<div class="card">${emptyState("shield-alert", "Insiden tidak ditemukan", "Insiden ini tidak ada atau bukan milik akun Anda.")}</div>`;
    return;
  }
  // Opening the details counts as "shown": the pop-up will not repeat it.
  if (!e.displayed_at) markDisplayed(e.id).catch(() => {});
  const d = e.details || {};
  const timeline = Array.isArray(e.timeline) ? [...e.timeline].reverse() : [];
  root.innerHTML = `
    <a class="sc-back" href="security-center.html">${icon("chevron-left", 18)} Semua event</a>
    <article class="card card-pad sc-detail" data-incident="${escapeHtml(e.incident_id)}">
      <header class="sc-detail-head">
        <div>${simBadge()}<h2>${escapeHtml(e.title)}</h2><p class="muted">${escapeHtml(e.message)}</p></div>
        ${ackChip(e)}
      </header>
      <p class="hint-box hint-box--warn">${icon("info", 18)}<span><strong>Ini simulasi terkendali.</strong> Akun, file, dan saldo Anda tidak benar-benar disusupi. Tujuannya melatih Anda mengenali dan menanggapi peringatan keamanan.</span></p>
      <dl class="sc-facts">${factRows(e).map(([k, v]) => `<div><dt>${escapeHtml(k)}</dt><dd>${v}</dd></div>`).join("")}
        <div><dt>Dikonfirmasi</dt><dd>${e.acknowledged_at ? escapeHtml(formatDateTime(e.acknowledged_at)) : "Belum"}</dd></div></dl>
      <section class="sc-section"><h3>Apa yang terjadi dalam simulasi</h3><p>${escapeHtml(d.what_happened || "-")}</p></section>
      <section class="sc-section"><h3>Mengapa peringatan ini muncul</h3><p>${escapeHtml(d.why_alert || "-")}</p></section>
      ${d.red_flags?.length ? `<section class="sc-section"><h3>Tanda bahaya</h3><ul class="sc-bullets">${d.red_flags.map((f) => `<li>${escapeHtml(f)}</li>`).join("")}</ul></section>` : ""}
      ${attackerTrace(e.attacker_indicators)}
      ${e.simulation_type === "ransomware" ? `<section class="sc-section"><h3>Dokumen sintetis &amp; tebusan</h3>${ransomNote(e)}<p class="alert-error" role="alert" hidden></p></section>` : ""}
      <section class="sc-section"><h3>Timeline</h3>
        <ol class="sc-timeline">${timeline.map((t) => `<li><span class="sc-tl-dot"></span><div><strong>${escapeHtml(statusLabel(t.status))}</strong>
          <p>${escapeHtml(t.message || "")}</p><small class="muted">${escapeHtml(t.at ? formatDateTime(t.at) : "")}</small></div></li>`).join("")}</ol></section>
      <section class="sc-section"><h3>Tindakan pertahanan yang disarankan</h3>
        <ul class="sc-checks">${(d.recommended_actions || []).map((a) => `<li>${icon("shield-check", 16)}<span>${escapeHtml(a)}</span></li>`).join("")}</ul></section>
      ${e.acknowledged_at ? "" : `<button type="button" class="btn btn-primary btn-block" data-ack>${icon("circle-check", 18)} Acknowledge</button>`}
    </article>`;

  const err = $(".alert-error", root);
  if (e.simulation_type === "ransomware") {
    bindRansom(root, e, {
      showError: (m) => { if (err) { err.textContent = m; err.hidden = false; } },
      onPaid: () => setTimeout(() => renderDetail(user, incidentId), 1200),
    });
  }
  $("[data-ack]", root)?.addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    try {
      await acknowledge(e.id);
      toast("Peringatan dikonfirmasi", "success");
      renderDetail(user, incidentId);
    } catch (ex) {
      btn.disabled = false;
      toast(friendlyError(ex), "error");
    }
  });
}
