// Automatic security alert pop-up on the Papay homepage.
//
// * New events arrive through Supabase Realtime (INSERT on security_events,
//   filtered to the signed-in user; RLS applies to Realtime too). If Realtime is
//   unavailable, the page polls instead. No refresh is needed either way.
// * Each incident is shown once: when it appears, displayed_at is saved in the
//   database, so it does not come back after a refresh. Events that arrived
//   while the user was away are shown after the next login.
// * Several events are shown one after another (queue, oldest first).
// * Ransomware events carry a ransom note with a Pay Ransom button that pays
//   with the user's virtual Papay balance (pay_simulation_ransom RPC).
import { supabase, friendlyError, config } from "./supabase.js";
import { $, escapeHtml, formatDateTime, formatIDR, icon, toast } from "./ui.js";
import {
  acknowledge, affectedItemsList, canPayRansom, fetchSecurityEvents, markDisplayed, payRansom,
  severityBadge, simBadge, statusLabel, TYPE_LABEL,
} from "./security-events.js";

export function initSecurityAlerts({ user, onBalance, onChange } = {}) {
  const queue = [];
  const seen = new Set();
  let showing = false;
  let pollTimer = null;
  let channel = null;

  const enqueue = (events) => {
    for (const e of events) {
      // RLS already limits rows to this user; check again before showing anything.
      if (!e || e.user_id !== user.id || !e.is_simulation || e.displayed_at || e.acknowledged_at || seen.has(e.id)) continue;
      seen.add(e.id);
      queue.push(e);
    }
    queue.sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)));
    if (!showing) next();
  };

  const poll = async () => {
    try { enqueue(await fetchSecurityEvents({ pendingOnly: true, limit: 10 })); } catch { /* next tick */ }
  };
  const startPolling = () => {
    if (pollTimer) return;
    pollTimer = setInterval(poll, config.alertPollMs);
  };

  function next() {
    const e = queue.shift();
    if (!e) { showing = false; return; }
    showing = true;
    // Persist "shown" first, so a refresh never shows the same incident again.
    markDisplayed(e.id).catch(() => {});
    openAlert(e, { onBalance, onChange, done: () => { onChange?.(); setTimeout(next, 250); } });
  }

  // Realtime first; fall back to polling when it is disabled or does not connect.
  if (config.alertsRealtime) {
    let connected = false;
    channel = supabase
      .channel(`security-events-${user.id}`)
      .on("postgres_changes", { event: "INSERT", schema: "public", table: "security_events", filter: `user_id=eq.${user.id}` },
        (payload) => enqueue([payload.new]))
      .subscribe((status) => {
        if (status === "SUBSCRIBED") { connected = true; clearInterval(pollTimer); pollTimer = null; poll(); }
        if (["CHANNEL_ERROR", "TIMED_OUT", "CLOSED"].includes(status)) startPolling();
      });
    setTimeout(() => { if (!connected) startPolling(); }, 5000);
  } else {
    startPolling();
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) poll(); });
  window.addEventListener("pagehide", () => { clearInterval(pollTimer); if (channel) supabase.removeChannel(channel); });
  poll(); // pending events from while the user was away
}

// --------------------------------------------------------------------- modal
function openAlert(e, { onBalance, done }) {
  const prevFocus = document.activeElement;
  const wrap = document.createElement("div");
  wrap.className = "alert-backdrop";
  wrap.innerHTML = `<section class="alert-modal ${e.simulation_type === "ransomware" ? "alert-modal--ransom" : ""}" role="alertdialog" aria-modal="true"
      aria-labelledby="alert-title" aria-describedby="alert-message" data-incident="${escapeHtml(e.incident_id)}">
    <button type="button" class="alert-close" data-later aria-label="Tutup, lihat nanti di Pusat Keamanan">${icon("x", 20)}</button>
    <div class="alert-top">
      <span class="alert-icon">${icon(e.simulation_type === "ransomware" ? "file-lock" : "shield-alert", 30)}</span>
      <p class="alert-kicker">SECURITY ALERT</p>
      ${simBadge()}
      <h2 id="alert-title">${escapeHtml(e.title)}</h2>
      <p id="alert-message" class="alert-message">${escapeHtml(e.message)}</p>
    </div>
    <dl class="alert-facts">
      <div><dt>Incident ID</dt><dd class="mono">${escapeHtml(e.incident_id)}</dd></div>
      <div><dt>Severity</dt><dd>${severityBadge(e.severity)}</dd></div>
      <div><dt>Status</dt><dd>${escapeHtml(statusLabel(e.status))}</dd></div>
      <div><dt>Time</dt><dd>${escapeHtml(formatDateTime(e.created_at))}</dd></div>
    </dl>
    ${e.simulation_type === "ransomware" ? ransomNote(e) : ""}
    <p class="alert-error" role="alert" hidden></p>
    <div class="alert-actions">
      <button type="button" class="btn btn-outline" data-details>${icon("file-search", 18)} View Details</button>
      <button type="button" class="btn btn-primary" data-ack>${icon("circle-check", 18)} Acknowledge</button>
    </div>
    <p class="alert-foot">${icon("info", 14)} Ini simulasi terkendali (${escapeHtml(TYPE_LABEL[e.simulation_type] || "")}). Akun, file, dan saldo Anda tidak benar-benar disusupi.</p>
  </section>`;
  document.body.appendChild(wrap);
  document.body.classList.add("no-scroll");
  requestAnimationFrame(() => wrap.classList.add("is-open"));
  const modal = $(".alert-modal", wrap);
  const err = $(".alert-error", wrap);
  const showError = (m) => { err.textContent = m; err.hidden = false; };

  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    wrap.classList.remove("is-open");
    document.body.classList.remove("no-scroll");
    document.removeEventListener("keydown", onKey);
    setTimeout(() => wrap.remove(), 200);
    prevFocus?.focus?.();
    done();
  };

  // Focus trap + Escape = "later" (the event stays in the Security Center).
  const onKey = (ev) => {
    if (ev.key === "Escape") return close();
    if (ev.key !== "Tab") return;
    const f = [...modal.querySelectorAll("button:not([disabled]), a[href]")].filter((n) => !n.hidden && n.offsetParent !== null);
    if (!f.length) return;
    if (ev.shiftKey && document.activeElement === f[0]) { ev.preventDefault(); f.at(-1).focus(); }
    else if (!ev.shiftKey && document.activeElement === f.at(-1)) { ev.preventDefault(); f[0].focus(); }
  };
  document.addEventListener("keydown", onKey);
  setTimeout(() => $("[data-ack]", wrap).focus(), 50);

  $("[data-later]", wrap).addEventListener("click", close);
  $("[data-details]", wrap).addEventListener("click", () => {
    close();
    window.location.href = `security-center.html?incident=${encodeURIComponent(e.incident_id)}`;
  });
  $("[data-ack]", wrap).addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    try {
      await acknowledge(e.id);
      toast("Peringatan dikonfirmasi. Detail tetap ada di Pusat Keamanan.", "success");
      close();
    } catch (ex) {
      btn.disabled = false;
      showError(friendlyError(ex));
    }
  });
  if (e.simulation_type === "ransomware") bindRansom(wrap, e, { onBalance, showError });
}

function payArea(e) {
  return canPayRansom(e)
    ? `<button type="button" class="btn btn-danger-soft btn-block" data-pay>${icon("banknote", 18)} Pay Ransom · ${escapeHtml(formatIDR(e.ransom_amount))}</button>
       <p class="ransom-hint">Dibayar dengan saldo Papay virtual. Di dunia nyata, membayar tebusan tidak menjamin file kembali.</p>`
    : `<p class="ransom-paid">${icon("circle-check", 16)} ${e.payment_status === "paid" ? "Tebusan simulasi sudah dibayar." : "Simulasi sudah selesai."}</p>`;
}

export function ransomNote(e) {
  return `<div class="ransom-note" data-ransom>
    <p class="ransom-title">${icon("file-lock", 18)} RANSOM NOTE <span class="muted">(simulasi)</span></p>
    <p class="ransom-text">Lima dokumen Anda telah "dienkripsi". Bayar <strong>${escapeHtml(formatIDR(e.ransom_amount))}</strong> untuk memulihkannya.</p>
    ${affectedItemsList(e.affected_items)}
    <div class="ransom-pay" data-pay-area>${payArea(e)}</div>
  </div>`;
}

export function bindRansom(wrap, e, { onBalance, showError, onPaid }) {
  const area = $("[data-pay-area]", wrap);
  const payBtn = $("[data-pay]", wrap);
  if (!payBtn) return;
  payBtn.addEventListener("click", () => {
    area.innerHTML = `<div class="ransom-confirm">
      <p><strong>Bayar ${escapeHtml(formatIDR(e.ransom_amount))} dari saldo Papay?</strong></p>
      <p class="ransom-hint">Saldo virtual Anda akan berkurang dan tercatat sebagai "Ransomware Simulation Payment".</p>
      <div class="ransom-confirm-actions">
        <button type="button" class="btn btn-outline" data-cancel>Batal</button>
        <button type="button" class="btn btn-danger" data-confirm-pay>${icon("banknote", 18)} Bayar sekarang</button>
      </div></div>`;
    $("[data-cancel]", area).addEventListener("click", () => {
      area.innerHTML = payArea(e);
      bindRansom(wrap, e, { onBalance, showError, onPaid });
    });
    $("[data-confirm-pay]", area).addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      btn.disabled = true;
      try {
        const result = await payRansom(e.incident_id);
        e.payment_status = "paid";
        e.affected_items = (e.affected_items || []).map((i) => ({ ...i, status: "recovered", recovered_by: "ransom_payment" }));
        $(".doc-list", wrap)?.replaceWith(document.createRange().createContextualFragment(affectedItemsList(e.affected_items)));
        area.innerHTML = `<p class="ransom-paid">${icon("circle-check", 16)} Payment: <strong>Paid</strong> · ${escapeHtml(formatIDR(result.amount))}. Lima dokumen sintetis kini Recovered.</p>`;
        onBalance?.(result.wallet_balance);
        onPaid?.(result);
        toast(`Ransomware Simulation Payment ${formatIDR(result.amount)} tercatat`, "success");
      } catch (ex) {
        btn.disabled = false;
        showError(friendlyError(ex));
      }
    });
  });
}
