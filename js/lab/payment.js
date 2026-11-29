// Security Lab - Mock Payment (fictional). Never touches Papay's wallet.
import {
  $, icon, toast, escapeHtml, setBusy, lab, initLabPage, tile, emptyPanel, status, fmtNum, fmtTime,
} from "./core.js";
import { setFieldError } from "../ui.js";

export function init() {
  return initLabPage("lab-payment", render);
}

async function render(root) {
  const [{ payments, stats }, meta, { sessions }] = await Promise.all([lab.get("/payments"), lab.get("/meta"), lab.get("/sessions")]);
  const preset = new URLSearchParams(location.search).get("session");

  root.innerHTML = `
    <p class="hint-box">${icon("info", 18)}<span>This is a fictional payment for classroom discussion. Amounts are in LAB credits, which have no value. Nothing here connects to your Papay wallet, Supabase or any payment provider, and paying never restores files.</span></p>

    <section class="tiles tiles--4">
      ${tile("Pending", fmtNum(stats.pending.count), "clock", `${fmtNum(stats.pending.amount)} LAB`)}
      ${tile("Confirmed", fmtNum(stats.confirmed.count), "circle-check", `${fmtNum(stats.confirmed.amount)} LAB`)}
      ${tile("Failed", fmtNum(stats.failed.count), "circle-x", `${fmtNum(stats.failed.amount)} LAB`)}
      ${tile("Total payments", fmtNum(payments.length), "banknote")}
    </section>

    <div class="lab-grid lab-grid--main">
      <section class="panel">
        <div class="panel-head"><h2>Payment history</h2></div>
        <div id="history"></div>
      </section>
      <section class="panel">
        <div class="panel-head"><h2>Create fictional payment</h2></div>
        <form id="pay-form" class="stack" novalidate>
          <div class="field"><label for="pay-recipient">Fictional recipient</label>
            <div class="input-wrap">${icon("user", 18)}<select id="pay-recipient">${meta.fictional_recipients.map((r) => `<option>${escapeHtml(r)}</option>`).join("")}</select></div></div>
          <div class="field"><label for="pay-amount">Amount (LAB credits)</label>
            <div class="input-wrap input-wrap--amount"><span class="prefix">LAB</span><input id="pay-amount" type="number" min="1" max="1000000" value="1500"></div></div>
          <div class="field"><label for="pay-session">Linked session (optional)</label>
            <div class="input-wrap">${icon("flask-conical", 18)}<select id="pay-session"><option value="">None</option>${sessions.map((s) => `<option value="${s.id}" ${s.id === preset ? "selected" : ""}>${escapeHtml(s.name)}</option>`).join("")}</select></div></div>
          <div class="field"><label for="pay-note">Note (optional)</label>
            <div class="input-wrap">${icon("file-text", 18)}<input id="pay-note" maxlength="120" placeholder="Tabletop exercise"></div></div>
          <button type="submit" class="btn btn-primary btn-block">Create pending payment</button>
        </form>
      </section>
    </div>`;

  renderHistory($("#history", root), payments);

  const form = $("#pay-form", root);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const amount = $("#pay-amount", form);
    const note = $("#pay-note", form);
    const n = Number(amount.value);
    const ok = Number.isInteger(n) && n >= 1 && n <= 1_000_000;
    setFieldError(amount, ok ? "" : "Whole number from 1 to 1,000,000.");
    const noteOk = /^[\w .,()'/-]{0,120}$/u.test(note.value.trim());
    setFieldError(note, noteOk ? "" : "Letters, numbers and basic punctuation only.");
    if (!ok || !noteOk) return;
    const btn = $("button[type=submit]", form);
    setBusy(btn, true, "Creating...");
    try {
      const sid = $("#pay-session", form).value;
      const { payment } = await lab.post("/payments", {
        recipient: $("#pay-recipient", form).value,
        amount: n,
        ...(note.value.trim() ? { note: note.value.trim() } : {}),
        ...(sid ? { session_id: sid } : {}),
      });
      toast(`Fictional payment ${payment.reference} is pending`, "success");
      init();
    } catch (err) {
      setBusy(btn, false);
      toast(err.message, "error");
    }
  });
}

function renderHistory(container, payments) {
  if (!payments.length) {
    container.innerHTML = emptyPanel("banknote", "No fictional payments", "Create one to walk through pending, confirmed and failed states.");
    return;
  }
  container.innerHTML = `<div class="table-wrap"><table class="lab-table">
    <thead><tr><th>Reference</th><th>Recipient</th><th class="num">Amount</th><th>Status</th><th>Created</th><th>Actions</th></tr></thead>
    <tbody>${payments.map((p) => `<tr>
      <td class="mono">${escapeHtml(p.reference)}</td><td>${escapeHtml(p.recipient)}</td>
      <td class="num">${fmtNum(p.amount)} ${escapeHtml(p.currency)}</td><td>${status(p.status)}</td><td>${fmtTime(p.created_at)}</td>
      <td>${p.status === "pending" ? `<div class="panel-actions"><button type="button" class="btn btn-soft btn-sm" data-ref="${p.reference}" data-action="confirm">Confirm</button>
        <button type="button" class="btn btn-ghost btn-sm" data-ref="${p.reference}" data-action="fail">Fail</button></div>` : '<span class="muted">-</span>'}</td></tr>`).join("")}</tbody></table></div>`;
  container.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-ref]");
    if (!btn) return;
    setBusy(btn, true, "...");
    try {
      const { payment } = await lab.post(`/payments/${btn.dataset.ref}/${btn.dataset.action}`);
      toast(`Payment ${payment.reference} ${payment.status} (simulated)`, "success");
    } catch (err) {
      toast(err.message, "error");
    }
    init();
  });
}
