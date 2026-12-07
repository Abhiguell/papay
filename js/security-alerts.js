// Security alert pop-up (Papay).
//
// * New events arrive through Supabase Realtime (INSERT on security_events,
//   filtered to the signed-in user; RLS applies to Realtime too). If Realtime is
//   unavailable, the page polls instead. No refresh is needed either way.
// * Each incident is shown once: when it appears, displayed_at is saved in the
//   database, so it does not come back after a refresh. Events that arrived
//   while the user was away are shown after the next login.
// * Several events are shown one after another (queue, oldest first).
// * LOCK MODE (ransomware): while a ransomware incident is active, unpaid and
//   not yet answered, the pop-up locks Papay like a real ransom screen. It
//   cannot be closed (no X, no Escape, no click outside) and comes back on every
//   Papay page and after a refresh. The user can only "Pay Ransom" (virtual
//   balance) or "Jangan bayar" (acknowledge). It unlocks by itself when the
//   admin resolves or stops the simulation. Logout and the SIMULASI label stay
//   visible, and only the Papay UI is locked: nothing is frozen server-side.
import { supabase, friendlyError, config } from "./supabase.js";
import { $, escapeHtml, formatDateTime, formatIDR, icon, toast } from "./ui.js";
import {
  acknowledge, affectedItemsList, canPayRansom, fetchLockingEvent, fetchSecurityEvent, fetchSecurityEvents,
  isLocking, markDisplayed, payRansom, severityBadge, simBadge, statusLabel, TYPE_LABEL,
} from "./security-events.js";

/**
 * @param {object} opts
 * @param {boolean} opts.showNew  show the regular pop-up for new events (homepage only);
 *                                the ransomware lock is enforced on every page regardless.
 */
export function initSecurityAlerts({ user, onBalance, onChange, showNew = true } = {}) {
  const queue = [];
  const seen = new Set();
  let showing = false;
  let pollTimer = null;
  let channel = null;

  const enqueue = (events) => {
    for (const e of events) {
      // RLS already limits rows to this user; check again before showing anything.
      if (!e || e.user_id !== user.id || !e.is_simulation || e.displayed_at || e.acknowledged_at || seen.has(e.id)) continue;
      if (!showNew && !isLocking(e)) continue;
      seen.add(e.id);
      queue.push(e);
    }
    queue.sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)));
    if (!showing) next();
  };

  const poll = async () => {
    try {
      // An active ransomware lock wins, even if it was already shown before.
      if (!showing) {
        const lock = await fetchLockingEvent();
        if (lock && lock.user_id === user.id) return show(lock);
      }
      enqueue(await fetchSecurityEvents({ pendingOnly: true, limit: 10 }));
    } catch { /* next tick */ }
  };
  const startPolling = () => {
    if (pollTimer) return;
    pollTimer = setInterval(poll, config.alertPollMs);
  };

  function show(e) {
    showing = true;
    seen.add(e.id);
    // Persist "shown" first, so a refresh never shows the same incident again
    // (a ransomware lock still comes back until it is answered).
    if (!e.displayed_at) markDisplayed(e.id).catch(() => {});
    openAlert(e, { onBalance, done: () => { onChange?.(); setTimeout(next, 250); } });
  }

  function next() {
    const e = queue.shift();
    if (!e) { showing = false; poll(); return; }
    show(e);
  }

  // Other pages only enforce an existing lock: check on load and when the tab
  // becomes visible again, without keeping a connection or a timer open.
  if (!showNew) {
    document.addEventListener("visibilitychange", () => { if (!document.hidden) poll(); });
    poll();
    return;
  }

  // Homepage: Realtime first; fall back to polling when it is disabled or does not connect.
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
  poll(); // active lock, or pending events from while the user was away
}

// --------------------------------------------------------------------- modal
function openAlert(e, { onBalance, done }) {
  let locked = isLocking(e);
  const prevFocus = document.activeElement;
  const wrap = document.createElement("div");
  wrap.className = "alert-backdrop";
  wrap.innerHTML = `<section class="alert-modal ${e.simulation_type === "ransomware" ? "alert-modal--ransom" : ""}" role="alertdialog" aria-modal="true"
      aria-labelledby="alert-title" aria-describedby="alert-message" data-incident="${escapeHtml(e.incident_id)}">
    <button type="button" class="alert-close" data-later aria-label="Tutup, lihat nanti di Pusat Keamanan">${icon("x", 20)}</button>
    <p class="alert-locked" data-locked-banner>${icon("lock", 16)} Papay terkunci (simulasi). Pilih salah satu tindakan di bawah.</p>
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
      <button type="button" class="btn btn-primary" data-ack>${icon("circle-check", 18)} <span data-ack-label>Acknowledge</span></button>
    </div>
    <p class="alert-foot">${icon("info", 14)} Ini simulasi terkendali (${escapeHtml(TYPE_LABEL[e.simulation_type] || "")}). Akun, file, dan saldo Anda tidak benar-benar disusupi.</p>
    <button type="button" class="alert-logout" data-logout data-lock-only>${icon("log-out", 14)} Logout</button>
  </section>`;
  document.body.appendChild(wrap);
  document.body.classList.add("no-scroll");
  requestAnimationFrame(() => wrap.classList.add("is-open"));
  const modal = $(".alert-modal", wrap);
  const err = $(".alert-error", wrap);
  const showError = (m) => { err.textContent = m; err.hidden = false; };

  // Locked: only Pay Ransom / "Jangan bayar" (+ Logout). Unlocked: normal pop-up.
  const applyLock = () => {
    modal.classList.toggle("is-locked", locked);
    wrap.classList.toggle("is-locked", locked);
    $("[data-later]", wrap).hidden = locked;
    $("[data-details]", wrap).hidden = locked;
    $("[data-locked-banner]", wrap).hidden = !locked;
    $("[data-lock-only]", wrap).hidden = !locked;
    $("[data-ack-label]", wrap).textContent = locked ? "Jangan bayar" : "Acknowledge";
  };
  applyLock();

  let closed = false;
  let lockTimer = null;
  const close = () => {
    if (closed) return;
    closed = true;
    clearInterval(lockTimer);
    wrap.classList.remove("is-open");
    document.body.classList.remove("no-scroll");
    document.removeEventListener("keydown", onKey);
    setTimeout(() => wrap.remove(), 200);
    prevFocus?.focus?.();
    done();
  };

  // Focus trap; Escape closes only when not locked ("later": the event stays in the Security Center).
  const onKey = (ev) => {
    if (ev.key === "Escape") { ev.preventDefault(); if (!locked) close(); return; }
    if (ev.key !== "Tab") return;
    const f = [...modal.querySelectorAll("button:not([disabled]), a[href]")].filter((n) => !n.hidden && n.offsetParent !== null);
    if (!f.length) return;
    if (ev.shiftKey && document.activeElement === f[0]) { ev.preventDefault(); f.at(-1).focus(); }
    else if (!ev.shiftKey && document.activeElement === f.at(-1)) { ev.preventDefault(); f[0].focus(); }
  };
  document.addEventListener("keydown", onKey);
  setTimeout(() => ($("[data-pay]", wrap) || $("[data-ack]", wrap)).focus(), 50);

  // While locked, check whether the admin resolved/stopped the simulation.
  if (locked) {
    lockTimer = setInterval(async () => {
      try {
        const fresh = await fetchSecurityEvent(e.incident_id);
        if (fresh && !isLocking(fresh)) {
          clearInterval(lockTimer);
          toast(fresh.status === "stopped" ? "Simulasi dihentikan oleh admin. Papay terbuka kembali." : "Insiden simulasi diselesaikan. Papay terbuka kembali.", "info", 5000);
          close();
        }
      } catch { /* keep the lock; try again */ }
    }, config.alertPollMs);
  }

  $("[data-later]", wrap).addEventListener("click", () => { if (!locked) close(); });
  $("[data-details]", wrap).addEventListener("click", () => {
    if (locked) return;
    close();
    window.location.href = `security-center.html?incident=${encodeURIComponent(e.incident_id)}`;
  });
  $("[data-ack]", wrap).addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    try {
      await acknowledge(e.id);
      toast(locked ? "Anda memilih tidak membayar: langkah yang tepat. Detail ada di Pusat Keamanan." : "Peringatan dikonfirmasi. Detail tetap ada di Pusat Keamanan.", "success", 5000);
      locked = false;
      close();
    } catch (ex) {
      btn.disabled = false;
      showError(friendlyError(ex));
    }
  });
  if (e.simulation_type === "ransomware") {
    bindRansom(wrap, e, {
      onBalance,
      showError,
      // Paying answers the ransom note: unlock and show the normal actions.
      onPaid: () => { locked = false; clearInterval(lockTimer); applyLock(); },
    });
  }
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
