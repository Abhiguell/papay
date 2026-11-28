// Wallet data access + Wallet page (balance, top up, withdraw, balance history).
import { supabase, config, friendlyError } from "./supabase.js";
import {
  $, $$, icon, toast, formatIDR, openSheet, confirmSheet, setBusy, setFieldError,
  bindAmountInput, parseAmount, newIdempotencyKey, txRow, emptyState, skeletonRows, go,
} from "./ui.js";
import { openTransactionDetail } from "./transactions.js";

// ---------------------------------------------------------------------------
// Data access (read-only queries are protected by RLS)
// ---------------------------------------------------------------------------
export async function fetchProfile(userId) {
  const { data, error } = await supabase.from("profiles").select("*").eq("id", userId).single();
  if (error) throw error;
  return data;
}

export async function fetchWallet() {
  const { data, error } = await supabase.from("wallets").select("id, balance, currency, updated_at").single();
  if (error) throw error;
  return data;
}

export async function fetchTransactions({ limit = 5, type, direction } = {}) {
  let q = supabase.from("transactions").select("*").order("created_at", { ascending: false }).limit(limit);
  if (type) q = q.eq("transaction_type", type);
  if (direction) q = q.eq("direction", direction);
  const { data, error } = await q;
  if (error) throw error;
  return data;
}

export async function unreadNotificationCount() {
  const { count } = await supabase.from("notifications").select("id", { count: "exact", head: true }).eq("is_read", false);
  return count || 0;
}

// ---------------------------------------------------------------------------
// Money movement. NEVER updates tables directly: always an atomic RPC,
// optionally through the wallet-operations Edge Function.
// ---------------------------------------------------------------------------
const RPC = {
  topup: (p) => ["topup_wallet", { p_amount: p.amount, p_payment_method: p.payment_method, p_provider: p.provider, p_idempotency_key: p.idempotency_key }],
  withdraw: (p) => ["withdraw_wallet", { p_amount: p.amount, p_bank_name: p.bank_name, p_account_number: p.account_number, p_idempotency_key: p.idempotency_key }],
  transfer: (p) => ["transfer_funds", { p_recipient_email: p.recipient_email, p_amount: p.amount, p_note: p.note || null, p_idempotency_key: p.idempotency_key }],
  pay_qris: (p) => ["pay_qris", { p_merchant_code: p.merchant_code, p_amount: p.amount, p_idempotency_key: p.idempotency_key }],
};

export async function walletOperation(action, payload) {
  if (!RPC[action]) throw new Error("Aksi tidak dikenal.");
  if (!/^[0-9]{1,12}$/.test(String(payload.amount))) throw new Error("Nominal tidak valid.");

  if (config.useEdgeFunctions) {
    const { data, error } = await supabase.functions.invoke("wallet-operations", { body: { action, payload } });
    if (error) {
      let message = error.message;
      try {
        const body = await error.context?.json?.();
        if (body?.error) message = body.error;
      } catch { /* keep default message */ }
      throw new Error(friendlyError({ message }));
    }
    return data.data;
  }

  const [fn, args] = RPC[action](payload);
  const { data, error } = await supabase.rpc(fn, args);
  if (error) throw new Error(friendlyError(error));
  return data;
}

// ---------------------------------------------------------------------------
// Balance visibility toggle (per-device preference)
// ---------------------------------------------------------------------------
const HIDE_KEY = "papay.hideBalance";
const readHidden = () => { try { return localStorage.getItem(HIDE_KEY) === "1"; } catch { return false; } };
const writeHidden = (v) => { try { localStorage.setItem(HIDE_KEY, v ? "1" : "0"); } catch { /* ignore */ } };

export function bindBalanceCard(card, balance) {
  const amountEl = $("[data-balance]", card);
  const toggle = $("[data-toggle-balance]", card);
  let hidden = readHidden();
  const paint = () => {
    amountEl.textContent = hidden ? "Rp ••••••" : formatIDR(balance);
    toggle.innerHTML = icon(hidden ? "eye-off" : "eye", 18);
    toggle.setAttribute("aria-label", hidden ? "Tampilkan saldo" : "Sembunyikan saldo");
    toggle.setAttribute("aria-pressed", String(hidden));
  };
  if (!toggle.dataset.bound) {
    toggle.dataset.bound = "1";
    toggle.addEventListener("click", () => { hidden = !hidden; writeHidden(hidden); paint(); });
  }
  paint();
  return (next) => { balance = next; paint(); };
}

// ---------------------------------------------------------------------------
// Withdraw sheet (used on Wallet page)
// ---------------------------------------------------------------------------
const BANKS = ["BCA", "BNI", "BRI", "Mandiri", "CIMB Niaga", "BSI"];

export function openWithdrawSheet(balance, savedBanks, onDone) {
  const form = document.createElement("form");
  form.className = "stack";
  form.noValidate = true;
  form.innerHTML = `
    <p class="sheet-balance">Saldo tersedia <strong>${formatIDR(balance)}</strong></p>
    ${savedBanks.length ? `<div class="chip-row" role="group" aria-label="Rekening tersimpan">${savedBanks.map((b) => `<button type="button" class="chip" data-bank="${b.provider_name}" data-acc="${b.account_reference}">${b.provider_name} ****${b.account_reference.slice(-4)}</button>`).join("")}</div>` : ""}
    <div class="field"><label for="wd-bank">Bank tujuan</label>
      <div class="input-wrap">${icon("landmark", 20)}<select id="wd-bank" required>${BANKS.map((b) => `<option>${b}</option>`).join("")}</select></div></div>
    <div class="field"><label for="wd-acc">Nomor rekening</label>
      <div class="input-wrap">${icon("credit-card", 20)}<input id="wd-acc" inputmode="numeric" autocomplete="off" placeholder="Contoh: 1234567890" maxlength="20"></div></div>
    <div class="field"><label for="wd-amount">Nominal</label>
      <div class="input-wrap input-wrap--amount"><span class="prefix">Rp</span><input id="wd-amount" placeholder="0" autocomplete="off"></div>
      <p class="field-hint">Minimal Rp 10.000, maksimal Rp 10.000.000</p></div>
    <button type="submit" class="btn btn-primary btn-block">Lanjutkan</button>`;
  const sheet = openSheet({ title: "Tarik Saldo", body: form });
  const amountInput = $("#wd-amount", form);
  bindAmountInput(amountInput);
  $$("[data-bank]", form).forEach((chip) => chip.addEventListener("click", () => {
    $("#wd-bank", form).value = BANKS.includes(chip.dataset.bank) ? chip.dataset.bank : BANKS[0];
    $("#wd-acc", form).value = chip.dataset.acc;
  }));

  const key = newIdempotencyKey();
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const acc = $("#wd-acc", form);
    const amount = parseAmount(amountInput.value);
    const accOk = /^[0-9]{6,20}$/.test(acc.value.trim());
    setFieldError(acc, accOk ? "" : "Nomor rekening 6-20 digit angka.");
    let amtMsg = "";
    if (!amount) amtMsg = "Masukkan nominal.";
    else if (BigInt(amount) < 10000n) amtMsg = "Minimal Rp 10.000.";
    else if (BigInt(amount) > 10000000n) amtMsg = "Maksimal Rp 10.000.000.";
    else if (Number(amount) > Number(balance)) amtMsg = "Saldo tidak mencukupi.";
    setFieldError(amountInput, amtMsg);
    if (!accOk || amtMsg) return;

    const bank = $("#wd-bank", form).value;
    sheet.close();
    const confirm = await confirmSheet({
      title: "Konfirmasi Tarik Saldo",
      amount,
      rows: [["Bank", bank], ["No. Rekening", `****${acc.value.trim().slice(-4)}`], ["Biaya", "Gratis"]],
      note: "Simulasi: dana tidak benar-benar ditransfer.",
      confirmText: "Tarik Saldo",
    });
    if (!confirm) return;
    const btn = $("[data-confirm]", confirm.body);
    setBusy(btn, true);
    try {
      const tx = await walletOperation("withdraw", { amount, bank_name: bank, account_number: acc.value.trim(), idempotency_key: key });
      confirm.close();
      onDone?.(tx);
    } catch (err) {
      setBusy(btn, false);
      toast(err.message, "error");
    }
  });
}

// ---------------------------------------------------------------------------
// Wallet page
// ---------------------------------------------------------------------------
export async function initWalletPage() {
  const card = $("#balance-card");
  const list = $("#balance-history");
  const tabs = $$("[data-filter]");
  let wallet = await fetchWallet();
  const repaint = bindBalanceCard(card, wallet.balance);
  let filter = "all";

  async function loadHistory() {
    list.innerHTML = skeletonRows(4);
    try {
      const rows = await fetchTransactions({ limit: 20, direction: filter === "all" ? undefined : filter });
      list.innerHTML = rows.length
        ? rows.map((tx) => txRow(tx, { compact: true })).join("")
        : emptyState("wallet", "Belum ada riwayat saldo", "Top up untuk mulai menggunakan Papay.");
      $$(".tx-row", list).forEach((row) => row.addEventListener("click", () => openTransactionDetail(rows.find((r) => r.id === row.dataset.txId))));
    } catch (err) {
      list.innerHTML = emptyState("circle-alert", "Gagal memuat", friendlyError(err));
    }
  }

  const stats = async () => {
    const { data } = await supabase.from("transactions").select("amount, direction").gte("created_at", new Date(Date.now() - 30 * 864e5).toISOString());
    let inSum = 0n, outSum = 0n;
    (data || []).forEach((t) => {
      const v = BigInt(Math.round(Number(t.amount)));
      if (t.direction === "credit") inSum += v; else outSum += v;
    });
    $("#stat-in").textContent = formatIDR(inSum.toString());
    $("#stat-out").textContent = formatIDR(outSum.toString());
  };

  tabs.forEach((tab) => tab.addEventListener("click", () => {
    tabs.forEach((t) => { t.classList.toggle("is-active", t === tab); t.setAttribute("aria-selected", String(t === tab)); });
    filter = tab.dataset.filter;
    loadHistory();
  }));

  $("#withdraw-btn").addEventListener("click", async () => {
    const { data: banks } = await supabase.from("payment_methods").select("*").eq("method_type", "bank");
    openWithdrawSheet(wallet.balance, banks || [], (tx) => {
      go("success.html", { id: tx.id });
    });
  });

  await Promise.all([loadHistory(), stats()]);
  // Keep balance fresh when returning to the tab.
  document.addEventListener("visibilitychange", async () => {
    if (document.visibilityState === "visible") {
      wallet = await fetchWallet();
      repaint(wallet.balance);
    }
  });
}
