// Shared UI helpers: formatting, toasts, bottom sheets, app shell, guards.
import { icon, hydrateIcons, logoMark } from "./icons.js";

export { icon, hydrateIcons, logoMark };

/** Absolute URL of the app root (folder that contains index.html). */
export const APP_ROOT = new URL("../", import.meta.url);
export const pageUrl = (name) => new URL(`pages/${name}`, APP_ROOT).href;
export const go = (name, params) => {
  const url = new URL(pageUrl(name));
  if (params) Object.entries(params).forEach(([k, v]) => url.searchParams.set(k, v));
  window.location.href = url.href;
};

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

export function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

// ---------------------------------------------------------------------------
// Money. Amounts are whole Rupiah; we keep them as digit strings when sending
// to the database so no floating-point arithmetic is ever involved.
// ---------------------------------------------------------------------------
const idr = new Intl.NumberFormat("id-ID", { maximumFractionDigits: 0 });
export const formatIDR = (value) => `Rp ${idr.format(Number(value || 0))}`;
export const formatSigned = (value, direction) => `${direction === "credit" ? "+" : "-"}${formatIDR(value)}`;

/** Parse "Rp 1.250.000" / "1250000" into a digit string, or "" if invalid. */
export function parseAmount(text) {
  const digits = String(text ?? "").replace(/[^0-9]/g, "").replace(/^0+(?=\d)/, "");
  return digits.length > 0 && digits.length <= 12 ? digits : "";
}

/** Live-format an amount input as "1.250.000" while typing. */
export function bindAmountInput(input, onChange) {
  input.setAttribute("inputmode", "numeric");
  input.addEventListener("input", () => {
    const digits = parseAmount(input.value);
    input.value = digits ? idr.format(Number(digits)) : "";
    onChange?.(digits);
  });
}

const dateFmt = new Intl.DateTimeFormat("id-ID", { day: "numeric", month: "short", year: "numeric" });
const timeFmt = new Intl.DateTimeFormat("id-ID", { hour: "2-digit", minute: "2-digit", hour12: false });
export const formatDate = (iso) => dateFmt.format(new Date(iso));
export const formatDateTime = (iso) => `${dateFmt.format(new Date(iso))}, ${timeFmt.format(new Date(iso)).replace(".", ":")}`;

export function newIdempotencyKey() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function initials(name) {
  return String(name || "P").trim().split(/\s+/).slice(0, 2).map((w) => w[0]?.toUpperCase() || "").join("") || "P";
}

// ---------------------------------------------------------------------------
// Transaction presentation
// ---------------------------------------------------------------------------
export const TX_TYPES = {
  topup: { label: "Top Up", icon: "arrow-down", tone: "in" },
  transfer_in: { label: "Transfer Masuk", icon: "arrow-down", tone: "in" },
  transfer_out: { label: "Transfer Keluar", icon: "arrow-up", tone: "out" },
  payment: { label: "Pembayaran QRIS", icon: "arrow-up", tone: "out" },
  withdraw: { label: "Tarik Saldo", icon: "arrow-up", tone: "out" },
  refund: { label: "Refund Training", icon: "arrow-down", tone: "in" },
};

/** Training ransom payment made from the Security Lab (migration 0004). */
export const isTrainingPayment = (tx) => tx?.transaction_type === "payment" && String(tx.description || "").startsWith("Simulasi tebusan");

/** Virtual ransom payment of a Security Lab simulation (migration 0007). */
export const isSimulationPayment = (tx) => tx?.status === "completed_simulation" || Boolean(tx?.incident_id);

const TX_STATUS = { success: "Berhasil", pending: "Diproses", failed: "Gagal", completed_simulation: "Completed — Simulation" };
export const txStatusLabel = (status) => TX_STATUS[status] || status;

export function txTitle(tx) {
  if (isSimulationPayment(tx)) return "Ransomware Simulation Payment";
  if (isTrainingPayment(tx)) return "Simulasi tebusan (training)";
  if (tx.transaction_type === "payment") return `Pembayaran QRIS`;
  if (tx.transaction_type === "topup") return tx.description?.startsWith("Top Up") ? tx.description : "Top Up Saldo";
  if (tx.transaction_type === "transfer_out") return `Transfer ke ${tx.counterparty_name || "-"}`;
  if (tx.transaction_type === "transfer_in") return `Transfer dari ${tx.counterparty_name || "-"}`;
  if (tx.transaction_type === "withdraw") return "Tarik Saldo";
  if (tx.transaction_type === "refund") return "Refund simulasi tebusan";
  return tx.description || "Transaksi";
}

export function txSubtitle(tx) {
  const where = tx.transaction_type === "payment" ? tx.merchant_name : null;
  return [where, formatDateTime(tx.created_at)].filter(Boolean).join(" · ");
}

export function txRow(tx, { compact = false } = {}) {
  const meta = TX_TYPES[tx.transaction_type] || TX_TYPES.payment;
  return `<button type="button" class="tx-row" data-tx-id="${escapeHtml(tx.id)}">
    <span class="tx-icon tx-icon--${meta.tone}">${icon(meta.icon, 18)}</span>
    <span class="tx-main">
      <span class="tx-title">${escapeHtml(txTitle(tx))}</span>
      <span class="tx-sub">${escapeHtml(compact ? formatDateTime(tx.created_at) : txSubtitle(tx))}</span>
    </span>
    <span class="tx-amount tx-amount--${meta.tone}">${formatSigned(tx.amount, tx.direction)}</span>
  </button>`;
}

export function emptyState(iconName, title, text) {
  return `<div class="empty-state">
    <span class="empty-icon">${icon(iconName, 26)}</span>
    <p class="empty-title">${escapeHtml(title)}</p>
    <p class="empty-text">${escapeHtml(text)}</p>
  </div>`;
}

export const skeletonRows = (n = 3) =>
  Array.from({ length: n }, () => `<div class="tx-row tx-row--skeleton"><span class="sk sk-circle"></span><span class="tx-main"><span class="sk sk-line"></span><span class="sk sk-line sk-short"></span></span></div>`).join("");

// ---------------------------------------------------------------------------
// Toasts
// ---------------------------------------------------------------------------
export function toast(message, type = "info", timeout = 3600) {
  let host = $("#toast-host");
  if (!host) {
    host = document.createElement("div");
    host.id = "toast-host";
    host.setAttribute("role", "status");
    host.setAttribute("aria-live", "polite");
    document.body.appendChild(host);
  }
  const iconName = { success: "circle-check", error: "circle-alert", info: "info" }[type] || "info";
  // Keep at most 3 toasts on screen so bursts of actions never cover the page.
  while (host.children.length >= 3) host.firstElementChild.remove();
  const el = document.createElement("div");
  el.className = `toast toast--${type}`;
  el.innerHTML = `${icon(iconName, 18)}<span>${escapeHtml(message)}</span>`;
  host.appendChild(el);
  requestAnimationFrame(() => el.classList.add("is-visible"));
  setTimeout(() => {
    el.classList.remove("is-visible");
    setTimeout(() => el.remove(), 300);
  }, timeout);
}

// ---------------------------------------------------------------------------
// Bottom sheet / modal (bottom sheet on mobile, centred dialog on desktop)
// ---------------------------------------------------------------------------
export function openSheet({ title, body, onClose, wide = false }) {
  const prevFocus = document.activeElement;
  const wrap = document.createElement("div");
  wrap.className = "sheet-backdrop";
  wrap.innerHTML = `<div class="sheet ${wide ? "sheet--wide" : ""}" role="dialog" aria-modal="true" aria-label="${escapeHtml(title)}">
      <div class="sheet-handle"></div>
      <div class="sheet-header">
        <h2 class="sheet-title">${escapeHtml(title)}</h2>
        <button type="button" class="icon-btn sheet-close" aria-label="Tutup">${icon("x", 20)}</button>
      </div>
      <div class="sheet-body"></div>
    </div>`;
  const bodyEl = $(".sheet-body", wrap);
  if (typeof body === "string") bodyEl.innerHTML = body;
  else if (body) bodyEl.appendChild(body);
  document.body.appendChild(wrap);
  document.body.classList.add("no-scroll");
  requestAnimationFrame(() => wrap.classList.add("is-open"));

  const close = () => {
    wrap.classList.remove("is-open");
    document.body.classList.remove("no-scroll");
    document.removeEventListener("keydown", onKey);
    setTimeout(() => wrap.remove(), 220);
    onClose?.();
    prevFocus?.focus?.();
  };
  const onKey = (e) => e.key === "Escape" && close();
  document.addEventListener("keydown", onKey);
  wrap.addEventListener("click", (e) => e.target === wrap && close());
  $(".sheet-close", wrap).addEventListener("click", close);
  setTimeout(() => $("input, button:not(.sheet-close)", bodyEl)?.focus(), 60);
  return { el: wrap, body: bodyEl, close };
}

export function confirmSheet({ title, rows, amount, confirmText = "Konfirmasi", note }) {
  return new Promise((resolve) => {
    let decided = false;
    const sheet = openSheet({
      title,
      body: `<div class="confirm">
        ${amount ? `<p class="confirm-label">Total</p><p class="confirm-amount">${formatIDR(amount)}</p>` : ""}
        <dl class="detail-list">${rows.map(([k, v]) => `<div><dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd></div>`).join("")}</dl>
        ${note ? `<p class="hint-box">${icon("shield-check", 18)}<span>${escapeHtml(note)}</span></p>` : ""}
        <button type="button" class="btn btn-primary btn-block" data-confirm>${escapeHtml(confirmText)}</button>
      </div>`,
      onClose: () => !decided && resolve(null),
    });
    $("[data-confirm]", sheet.body).addEventListener("click", () => {
      decided = true;
      resolve(sheet);
    });
  });
}

export function setBusy(button, busy, busyText = "Memproses...") {
  if (!button) return;
  if (busy) {
    button.dataset.label = button.innerHTML;
    button.disabled = true;
    button.classList.add("is-busy");
    button.innerHTML = `<span class="spinner" aria-hidden="true"></span><span>${escapeHtml(busyText)}</span>`;
  } else {
    button.disabled = false;
    button.classList.remove("is-busy");
    if (button.dataset.label) button.innerHTML = button.dataset.label;
  }
}

export function setFieldError(input, message) {
  const field = input.closest(".field");
  if (!field) return;
  field.classList.toggle("has-error", Boolean(message));
  let err = $(".field-error", field);
  if (!err) {
    err = document.createElement("p");
    err.className = "field-error";
    field.appendChild(err);
  }
  err.textContent = message || "";
  input.setAttribute("aria-invalid", message ? "true" : "false");
}

// ---------------------------------------------------------------------------
// App shell: sidebar (desktop) + bottom nav (mobile)
// ---------------------------------------------------------------------------
const NAV = [
  { id: "dashboard", label: "Beranda", icon: "house", href: "dashboard.html" },
  { id: "history", label: "Riwayat", icon: "history", href: "history.html" },
  { id: "wallet", label: "Wallet", icon: "wallet", href: "wallet.html" },
  { id: "profile", label: "Profil", icon: "user", href: "profile.html" },
];
const SIDE_EXTRA = [
  { id: "scan", label: "Scan QRIS", icon: "scan", href: "scan.html" },
  { id: "transfer", label: "Kirim Uang", icon: "send", href: "transfer.html" },
  { id: "topup", label: "Top Up", icon: "circle-plus", href: "topup.html" },
  { id: "payment", label: "Metode Pembayaran", icon: "credit-card", href: "payment.html" },
  { id: "notifications", label: "Notifikasi", icon: "bell", href: "notifications.html" },
  { id: "security-center", label: "Pusat Keamanan", icon: "shield-check", href: "security-center.html" },
  { id: "settings", label: "Pengaturan", icon: "settings", href: "settings.html" },
];

// Admin entries are only a UI convenience. The admin page's data comes from
// RPCs that verify the role in the database, so showing/hiding links here is
// never what protects anything.
export const ADMIN_NAV = [
  { id: "admin", label: "Admin Dashboard", icon: "layout-dashboard", href: "admin.html" },
];

export function renderShell(active, { admin = false } = {}) {
  const navFor = ["settings", "notifications", "admin", "security-center"].includes(active) ? "profile" : active;
  const sidebar = $("#sidebar");
  if (sidebar) {
    const link = (n) => `<a class="side-link ${n.id === active ? "is-active" : ""}" href="${n.href}" ${n.id === active ? 'aria-current="page"' : ""}>${icon(n.icon, 20)}<span>${n.label}</span></a>`;
    sidebar.innerHTML = `
      <a class="side-brand" href="dashboard.html">${logoMark(34)}<span>Papay</span></a>
      <nav class="side-nav" aria-label="Navigasi utama">
        <p class="side-label">Menu</p>${NAV.map(link).join("")}
        <p class="side-label">Layanan</p>${SIDE_EXTRA.map(link).join("")}
        ${admin ? `<p class="side-label">Admin</p>${ADMIN_NAV.map(link).join("")}` : ""}
      </nav>
      <div class="side-footer">
        <button type="button" class="side-link side-logout" data-logout>${icon("log-out", 20)}<span>Logout</span></button>
      </div>`;
    sidebar.querySelector(".side-link.is-active")?.scrollIntoView({ block: "nearest" });
  }
  const bottom = $("#bottom-nav");
  if (bottom) {
    bottom.setAttribute("aria-label", "Navigasi utama");
    bottom.innerHTML = NAV.map((n) => `<a class="bn-item ${n.id === navFor ? "is-active" : ""}" href="${n.href}" ${n.id === navFor ? 'aria-current="page"' : ""}>${icon(n.icon, 22)}<span>${n.label}</span></a>`).join("");
  }
  hydrateIcons();
}

export function showConfigError() {
  document.body.innerHTML = `<main class="config-error">
    <div class="config-card">
      ${logoMark(56)}
      <h1>Supabase belum dikonfigurasi</h1>
      <p>Salin <code>.env.example</code> menjadi <code>.env</code>, isi <code>SUPABASE_URL</code> dan <code>SUPABASE_ANON_KEY</code>, lalu jalankan <code>./scripts/generate-env.sh</code>. Lihat README untuk langkah lengkap.</p>
    </div>
  </main>`;
}
