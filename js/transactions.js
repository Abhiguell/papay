// Transaction history page, detail sheet and success page.
import { supabase, friendlyError } from "./supabase.js";
import {
  $, $$, icon, toast, formatIDR, formatDateTime, openSheet, txRow, txTitle, TX_TYPES,
  emptyState, skeletonRows, escapeHtml, go, isTrainingPayment, newIdempotencyKey, setBusy, pageUrl,
} from "./ui.js";

const CATEGORY = {
  all: null,
  topup: ["topup"],
  transfer: ["transfer_in", "transfer_out"],
  payment: ["payment"],
  withdraw: ["withdraw"],
};

export function openTransactionDetail(tx, { onChange } = {}) {
  if (!tx) return;
  const meta = TX_TYPES[tx.transaction_type] || TX_TYPES.payment;
  const rows = [
    ["Jenis", meta.label],
    tx.merchant_name && ["Merchant", tx.merchant_name],
    tx.counterparty_name && [tx.direction === "credit" ? "Pengirim" : "Tujuan", tx.counterparty_name],
    ["Tanggal", formatDateTime(tx.created_at)],
    ["Metode", tx.payment_method],
    ["Keterangan", tx.description],
    ["Saldo akhir", formatIDR(tx.balance_after)],
    ["Status", tx.status === "success" ? "Berhasil" : tx.status === "pending" ? "Diproses" : "Gagal"],
  ].filter(Boolean);

  const sheet = openSheet({
    title: "Detail Transaksi",
    body: `<div class="tx-detail">
      <span class="tx-detail-icon tx-icon--${meta.tone}">${icon(meta.icon, 26)}</span>
      <p class="tx-detail-title">${escapeHtml(txTitle(tx))}</p>
      <p class="tx-detail-amount tx-amount--${meta.tone}">${tx.direction === "credit" ? "+" : "-"}${formatIDR(tx.amount)}</p>
      <span class="badge badge--${tx.status}">${tx.status === "success" ? "Berhasil" : tx.status}</span>
      <dl class="detail-list">${rows.map(([k, v]) => `<div><dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd></div>`).join("")}</dl>
      <div class="code-box">
        <span><small>Kode transaksi</small><strong>${escapeHtml(tx.transaction_code)}</strong></span>
        <button type="button" class="icon-btn" data-copy aria-label="Salin kode transaksi">${icon("copy", 18)}</button>
      </div>
      ${isTrainingPayment(tx) ? `<div class="refund-box" data-refund-box><p class="muted">Memeriksa status refund...</p></div>` : ""}
    </div>`,
  });
  if (isTrainingPayment(tx)) setupRefund(sheet, tx, onChange);
  $("[data-copy]", sheet.body).addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(tx.transaction_code);
      toast("Kode transaksi disalin", "success");
    } catch {
      toast("Tidak dapat menyalin", "error");
    }
  });
}

// Training ransom payments (Security Lab) can be refunded once.
async function setupRefund(sheet, tx, onChange) {
  const box = $("[data-refund-box]", sheet.body);
  const { data: refund, error } = await supabase.from("transactions").select("id, created_at")
    .eq("transaction_type", "refund").eq("reference_id", tx.id).maybeSingle();
  if (error) {
    box.innerHTML = `<p class="muted">Status refund tidak dapat dimuat.</p>`;
    return;
  }
  if (refund) {
    box.innerHTML = `<p class="hint-box">${icon("circle-check", 18)}<span>Saldo training ini sudah dikembalikan pada ${escapeHtml(formatDateTime(refund.created_at))}.</span></p>`;
    return;
  }
  box.innerHTML = `<p class="hint-box">${icon("info", 18)}<span>Ini pembayaran simulasi tebusan dari Papay Security Lab. Kamu bisa mengembalikan saldonya satu kali.</span></p>
    <button type="button" class="btn btn-primary btn-block" data-refund>${icon("rotate-ccw", 18)} Kembalikan saldo training</button>`;
  const key = newIdempotencyKey();
  $("[data-refund]", box).addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    setBusy(btn, true, "Mengembalikan...");
    const { error: rpcError } = await supabase.rpc("refund_training_payment", { p_transaction_id: tx.id, p_idempotency_key: key });
    if (rpcError) {
      setBusy(btn, false);
      return toast(friendlyError(rpcError), "error");
    }
    toast(`${formatIDR(tx.amount)} dikembalikan ke saldo Papay`, "success");
    sheet.close();
    onChange?.();
  });
}

// ---------------------------------------------------------------------------
// History page: search + category + date range + pagination
// ---------------------------------------------------------------------------
const PAGE_SIZE = 20;

function groupByDay(rows) {
  const fmt = new Intl.DateTimeFormat("id-ID", { weekday: "long", day: "numeric", month: "long", year: "numeric" });
  const today = new Date().toDateString();
  const yesterday = new Date(Date.now() - 864e5).toDateString();
  const groups = new Map();
  rows.forEach((tx) => {
    const d = new Date(tx.created_at);
    const key = d.toDateString();
    const label = key === today ? "Hari ini" : key === yesterday ? "Kemarin" : fmt.format(d);
    if (!groups.has(label)) groups.set(label, []);
    groups.get(label).push(tx);
  });
  return groups;
}

export async function initHistoryPage() {
  const list = $("#history-list");
  const search = $("#history-search");
  const from = $("#date-from");
  const to = $("#date-to");
  const more = $("#load-more");
  const summary = $("#history-summary");
  const state = { category: "all", term: "", from: "", to: "", page: 0, rows: [] };

  const params = new URLSearchParams(location.search);
  if (params.get("category") && CATEGORY[params.get("category")] !== undefined) state.category = params.get("category");

  function sanitizeTerm(t) {
    // Strip characters that have meaning in PostgREST filter syntax.
    return t.replace(/[,()*%\\:"']/g, " ").trim().slice(0, 50);
  }

  function buildQuery() {
    let q = supabase.from("transactions").select("*", { count: "exact" }).order("created_at", { ascending: false });
    const types = CATEGORY[state.category];
    if (types) q = q.in("transaction_type", types);
    if (state.from) q = q.gte("created_at", new Date(`${state.from}T00:00:00`).toISOString());
    if (state.to) q = q.lte("created_at", new Date(`${state.to}T23:59:59.999`).toISOString());
    const term = sanitizeTerm(state.term);
    if (term) q = q.or(`description.ilike.*${term}*,merchant_name.ilike.*${term}*,counterparty_name.ilike.*${term}*,transaction_code.ilike.*${term}*`);
    return q.range(state.page * PAGE_SIZE, state.page * PAGE_SIZE + PAGE_SIZE - 1);
  }

  function render(total) {
    if (!state.rows.length) {
      list.innerHTML = emptyState("search", "Tidak ada transaksi", "Coba ubah kata kunci atau filter tanggal.");
    } else {
      list.innerHTML = Array.from(groupByDay(state.rows))
        .map(([label, rows]) => `<section class="day-group"><h3 class="day-label">${escapeHtml(label)}</h3><div class="card list-card">${rows.map((tx) => txRow(tx)).join("")}</div></section>`)
        .join("");
    }
    more.hidden = state.rows.length >= total;
    summary.textContent = total ? `${total} transaksi` : "";
  }

  async function load({ append = false } = {}) {
    if (!append) {
      state.page = 0;
      state.rows = [];
      list.innerHTML = `<div class="card list-card">${skeletonRows(5)}</div>`;
    }
    const { data, error, count } = await buildQuery();
    if (error) {
      list.innerHTML = emptyState("circle-alert", "Gagal memuat riwayat", friendlyError(error));
      return;
    }
    state.rows = append ? state.rows.concat(data) : data;
    render(count || 0);
  }

  list.addEventListener("click", (e) => {
    const row = e.target.closest(".tx-row");
    if (row) openTransactionDetail(state.rows.find((r) => r.id === row.dataset.txId), { onChange: () => load() });
  });

  const chips = $$("[data-category]");
  const paintChips = () => chips.forEach((c) => {
    const on = c.dataset.category === state.category;
    c.classList.toggle("is-active", on);
    c.setAttribute("aria-pressed", String(on));
  });
  chips.forEach((chip) => chip.addEventListener("click", () => {
    state.category = chip.dataset.category;
    paintChips();
    load();
  }));
  paintChips();

  let debounce;
  search.addEventListener("input", () => {
    clearTimeout(debounce);
    debounce = setTimeout(() => { state.term = search.value; load(); }, 300);
  });
  const onDate = () => {
    if (from.value && to.value && from.value > to.value) {
      toast("Tanggal awal harus sebelum tanggal akhir", "error");
      return;
    }
    state.from = from.value;
    state.to = to.value;
    load();
  };
  from.addEventListener("change", onDate);
  to.addEventListener("change", onDate);
  $("#reset-filters").addEventListener("click", () => {
    search.value = from.value = to.value = "";
    Object.assign(state, { category: "all", term: "", from: "", to: "" });
    paintChips();
    load();
  });
  more.addEventListener("click", () => { state.page += 1; load({ append: true }); });

  await load();
}

// ---------------------------------------------------------------------------
// Success page (after QRIS / top up / transfer / withdraw)
// ---------------------------------------------------------------------------
export async function initSuccessPage() {
  const id = new URLSearchParams(location.search).get("id");
  const root = $("#success");
  if (!id || !/^[0-9a-f-]{36}$/i.test(id)) return go("dashboard.html");
  const { data: tx, error } = await supabase.from("transactions").select("*").eq("id", id).maybeSingle();
  if (error || !tx) {
    root.innerHTML = emptyState("circle-alert", "Transaksi tidak ditemukan", "Periksa riwayat transaksi Anda.");
    return;
  }
  const headline = {
    payment: "Pembayaran Berhasil!",
    topup: "Top Up Berhasil!",
    transfer_out: "Transfer Berhasil!",
    withdraw: "Tarik Saldo Berhasil!",
  }[tx.transaction_type] || "Transaksi Berhasil!";

  const rows = [
    tx.merchant_name && ["Merchant", tx.merchant_name],
    tx.counterparty_name && ["Tujuan", tx.counterparty_name],
    ["Tanggal", formatDateTime(tx.created_at)],
    ["Metode", tx.payment_method],
    ["Kode transaksi", tx.transaction_code],
    ["Sisa saldo", formatIDR(tx.balance_after)],
  ].filter(Boolean);

  $("[data-headline]", root).textContent = headline;
  $("[data-amount]", root).textContent = formatIDR(tx.amount);
  $("[data-rows]", root).innerHTML = rows.map(([k, v]) => `<div><dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd></div>`).join("");

  // Returning from a Security Lab ransom demand paid with Papay.
  const params = new URLSearchParams(location.search);
  const hex = /^[a-f0-9]{32}$/;
  if (isTrainingPayment(tx)) {
    $("[data-headline]", root).textContent = "Simulasi Tebusan Dibayar";
    if (hex.test(params.get("lab_session") || "") && hex.test(params.get("lab_demand") || "")) {
      const back = new URL(pageUrl("lab-incidents.html"));
      back.searchParams.set("session", params.get("lab_session"));
      back.searchParams.set("demand", params.get("lab_demand"));
      back.searchParams.set("paid_tx", tx.transaction_code);
      const home = $(".success .btn-primary", root);
      home.classList.replace("btn-primary", "btn-outline");
      home.insertAdjacentHTML("beforebegin", `<a class="btn btn-primary btn-lg btn-block" data-lab-return href="${back.href}">${icon("flask-conical", 18)} Kembali ke Security Lab</a>`);
      $("[data-lab-return]", root).style.marginTop = "26px";
      home.style.marginTop = "10px";
    }
  }
  root.classList.add("is-ready");
}
