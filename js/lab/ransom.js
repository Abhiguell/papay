// Security Lab - simulated ransom demand pop-up and the pay / don't-pay decision.
//
// Payment paths:
//  * LAB_REAL_PAYMENT=true  -> redirect to Papay's own QRIS page (scan.html)
//    paying the training merchant SECLABTRAIN. Papay returns to the lab with
//    the transaction code, which the lab records as "reported by browser".
//    This module never calls wallet RPCs itself; Papay's normal payment flow does.
//  * otherwise             -> fictional LAB credits handled by the lab service.
import { config } from "../supabase.js";
import { pageUrl } from "../ui.js";
import { $, icon, toast, escapeHtml, openSheet, setBusy, lab, fmtNum, fmtRansom, status } from "./core.js";

const POSTPONE_KEY = (id) => `papay.lab.postponed.${id}`;
const TRAINING_MERCHANT = "SECLABTRAIN";
const OUTCOME_TEXT = {
  decryptor_works: {
    title: "The attacker sent a working decryptor",
    text: "Your files came back this time. In real incidents this is never guaranteed, and the payment funds further attacks.",
    tone: "decryptor_works",
  },
  partial: {
    title: "The decryptor only partly worked",
    text: "Some files are still locked or damaged. Decryptors are often buggy; the rest must come from backups.",
    tone: "partial",
  },
  no_response: {
    title: "The attacker never replied",
    text: "The payment is gone and no decryptor arrived. Only backups can restore the files now.",
    tone: "no_response",
  },
  re_extortion: {
    title: "The attacker demanded more",
    text: "Instead of a decryptor, a second, larger demand arrived. Paying once marked you as willing to pay.",
    tone: "re_extortion",
  },
};

export const isPostponed = (demand) => {
  try { return sessionStorage.getItem(POSTPONE_KEY(demand.id)) === "1"; } catch { return false; }
};
const postpone = (demand) => { try { sessionStorage.setItem(POSTPONE_KEY(demand.id), "1"); } catch { /* ignore */ } };

const CHECKLIST = [
  "Isolate affected machines from the network",
  "Preserve evidence: logs, the ransom note, affected samples",
  "Check that backups are intact and were taken before the attack",
  "Restore from a verified, known-good backup",
  "Report the incident to management and the relevant authorities",
  "Do not pay: payment does not guarantee recovery and funds criminals",
];

/** Show the simulated ransom demand. onChange(result) runs after any decision. */
export function showRansomDemand(session, demand, { onChange } = {}) {
  const affected = session.stats?.locked ?? 0;
  let decided = false;
  const body = document.createElement("div");
  body.className = "ransom";
  body.innerHTML = `
    <span class="notice-sim-tag">${icon("flask-conical", 13)} Training simulation - Papay Security Lab</span>
    <div class="ransom-lock">${icon("file-lock", 34)}</div>
    <h3 class="ransom-title">Your files have been locked</h3>
    <p class="ransom-text">${fmtNum(affected)} synthetic documents in <strong>${escapeHtml(session.name)}</strong> can no longer be opened.
      Pay to receive a decryption tool${demand.round > 1 ? " (second demand)" : ""}.</p>
    <dl class="ransom-facts">
      <div><dt>Demand</dt><dd class="ransom-amount">${fmtRansom(demand.amount)}</dd></div>
      <div><dt>Deadline</dt><dd>72 hours (fictional)</dd></div>
      <div><dt>Round</dt><dd>#${demand.round}</dd></div>
    </dl>
    ${config.labRealPayment
      ? `<p class="hint-box hint-box--warn">${icon("triangle-alert", 18)}<span>Paying opens Papay's payment page and deducts ${fmtRansom(demand.amount)} from your Papay balance (training merchant). You can refund it once from Riwayat.</span></p>`
      : `<p class="hint-box">${icon("info", 18)}<span>Paid with fictional LAB credits. Your Papay balance is not affected.</span></p>`}
    <div class="ransom-actions">
      <button type="button" class="btn btn-danger-soft btn-block" data-pay>${icon("banknote", 18)} Pay ${fmtRansom(demand.amount)}</button>
      <button type="button" class="btn btn-primary btn-block" data-decline>${icon("shield-check", 18)} Don't pay - go to Recovery Center</button>
      <button type="button" class="btn btn-ghost btn-block" data-guide aria-expanded="false">${icon("circle-help", 18)} What should a defender do?</button>
    </div>
    <ol class="ransom-guide" hidden>${CHECKLIST.map((c) => `<li>${escapeHtml(c)}</li>`).join("")}</ol>`;

  const sheet = openSheet({
    title: "Ransom demand",
    body,
    wide: true,
    onClose: () => { if (!decided) postpone(demand); },
  });

  $("[data-guide]", body).addEventListener("click", (e) => {
    const list = $(".ransom-guide", body);
    list.hidden = !list.hidden;
    e.currentTarget.setAttribute("aria-expanded", String(!list.hidden));
  });

  $("[data-decline]", body).addEventListener("click", async (e) => {
    setBusy(e.currentTarget, true, "Recording...");
    try {
      await lab.post(`/sessions/${session.id}/demands/${demand.id}/decline`);
      decided = true;
      sheet.close();
      toast("Decision recorded: not paying", "success");
      window.location.href = `lab-recovery.html?session=${session.id}`;
    } catch (err) {
      setBusy(e.currentTarget, false);
      toast(err.message, "error");
    }
  });

  $("[data-pay]", body).addEventListener("click", async (e) => {
    if (config.labRealPayment) {
      decided = true;
      const url = new URL(pageUrl("scan.html"));
      url.searchParams.set("merchant", TRAINING_MERCHANT);
      url.searchParams.set("amount", String(demand.amount));
      url.searchParams.set("lab_session", session.id);
      url.searchParams.set("lab_demand", demand.id);
      window.location.href = url.href;
      return;
    }
    setBusy(e.currentTarget, true, "Paying...");
    try {
      const result = await lab.post(`/sessions/${session.id}/demands/${demand.id}/pay`, { channel: "lab" });
      decided = true;
      sheet.close();
      showOutcome(result, { onChange });
      onChange?.(result);
    } catch (err) {
      setBusy(e.currentTarget, false);
      toast(err.message, "error");
    }
  });
  return sheet;
}

/** Explain what the attacker did after the payment. */
export function showOutcome(result, { onChange } = {}) {
  const o = OUTCOME_TEXT[result.outcome] || OUTCOME_TEXT.no_response;
  const d = result.demand;
  const body = document.createElement("div");
  body.className = "ransom";
  body.innerHTML = `
    <span class="notice-sim-tag">${icon("flask-conical", 13)} Training simulation</span>
    <h3 class="ransom-title">${escapeHtml(o.title)}</h3>
    <p class="ransom-text">${escapeHtml(o.text)}</p>
    <dl class="ransom-facts">
      <div><dt>Paid</dt><dd>${fmtRansom(d.amount)}</dd></div>
      <div><dt>Files restored</dt><dd>${fmtNum(result.restored)} of ${fmtNum(result.total_locked || result.restored)}</dd></div>
      <div><dt>Outcome</dt><dd>${status(o.tone)}</dd></div>
    </dl>
    ${d.channel === "papay" ? `<p class="hint-box">${icon("info", 18)}<span>Paid with Papay transaction ${escapeHtml(d.payment_reference)}. The lab records it as reported by the browser (not verified). Refund it from Riwayat when the exercise is over.</span></p>` : ""}
    <div class="ransom-actions">
      ${result.next_demand ? `<button type="button" class="btn btn-danger-soft btn-block" data-next>${icon("shield-alert", 18)} View the new demand</button>` : ""}
      <a class="btn btn-primary btn-block" href="lab-recovery.html?session=${d.session_id}">${icon("rotate-ccw", 18)} Go to Recovery Center</a>
      <button type="button" class="btn btn-ghost btn-block" data-close>Close</button>
    </div>`;
  const sheet = openSheet({ title: "After the payment", body, wide: true });
  $("[data-close]", body).addEventListener("click", () => sheet.close());
  $("[data-next]", body)?.addEventListener("click", () => {
    sheet.close();
    showRansomDemand(result.session, result.next_demand, { onChange });
  });
}

/**
 * Papay's success page sends the user back with ?demand=...&paid_tx=QR...
 * Record that payment with the lab service once, then clean the URL.
 */
export async function processPapayReturn(sessionId, { onChange } = {}) {
  const params = new URLSearchParams(location.search);
  const demandId = params.get("demand");
  const tx = params.get("paid_tx");
  if (!demandId || !tx) return false;
  const clean = new URL(location.href);
  clean.searchParams.delete("demand");
  clean.searchParams.delete("paid_tx");
  history.replaceState(null, "", clean);
  if (!/^[a-f0-9]{32}$/.test(demandId) || !/^QR\d{6}[A-F0-9]{10}$/.test(tx)) {
    toast("Invalid payment return link.", "error");
    return false;
  }
  try {
    const result = await lab.post(`/sessions/${sessionId}/demands/${demandId}/pay`, { channel: "papay", reference: tx });
    showOutcome(result, { onChange });
    onChange?.(result);
    return true;
  } catch (err) {
    toast(err.code === "demand_closed" || err.code === "reference_used" ? "This payment was already recorded." : err.message,
      err.code === "demand_closed" || err.code === "reference_used" ? "info" : "error");
    return false;
  }
}

export function demandCard(session, summary) {
  const demands = summary.demands || [];
  if (!demands.length) return "";
  return `<section class="panel">
    <div class="panel-head"><div><h2>Ransom demand</h2><p>${config.labRealPayment ? "Paid with Papay balance (training merchant)" : "Paid with fictional LAB credits"}</p></div>
      ${session.open_demand ? `<button type="button" class="btn btn-danger-soft btn-sm" data-open-demand>${icon("shield-alert", 16)} Open demand</button>` : ""}</div>
    <div class="table-wrap"><table class="lab-table">
      <thead><tr><th>#</th><th class="num">Amount</th><th>Decision</th><th>Paid with</th><th>Outcome</th><th class="num">Files restored</th></tr></thead>
      <tbody>${demands.map((d) => `<tr><td>${d.round}</td><td class="num">${fmtRansom(d.amount)}</td>
        <td>${d.status === "open" ? status("pending", "Waiting") : status(d.status)}</td>
        <td>${d.channel === "papay" ? `Papay <span class="mono">${escapeHtml(d.payment_reference)}</span><span class="feed-meta">reported by browser, not verified</span>` : d.channel === "lab" ? "LAB credits" : "-"}</td>
        <td>${d.outcome ? status(d.outcome) : "-"}</td><td class="num">${d.status === "paid" ? fmtNum(d.files_restored) : "-"}</td></tr>`).join("")}</tbody></table></div>
  </section>`;
}
