// Admin Dashboard. Every number and row here comes from admin_* RPCs that
// re-check the caller's role in the database; the page-level redirect in
// app.js is only a convenience for non-admins.
import { supabase, friendlyError, config } from "./supabase.js";
import { $, $$, icon, escapeHtml, emptyState, formatDateTime, formatIDR, toast, hydrateIcons } from "./ui.js";

const PAGE_SIZE = 20;
const numberFmt = new Intl.NumberFormat("id-ID");

const AUDIT_LABELS = {
  "account.role_changed": "Role akun diubah",
  "simulation.consent_granted": "Pengguna menyetujui simulasi",
  "simulation.consent_revoked": "Pengguna mencabut persetujuan simulasi",
  "admin.users_listed": "Admin membuka daftar pengguna",
  "lab.target_checked": "Security Lab memeriksa kelayakan target",
  "lab.event_delivered": "Event simulasi dikirim ke pengguna",
  "lab.event_rejected": "Event simulasi ditolak (target tidak memenuhi syarat)",
  "lab.event_conflict": "Event simulasi ditolak (ID insiden milik pengguna lain)",
};

async function rpc(name, args) {
  const { data, error } = await supabase.rpc(name, args);
  if (error) throw error;
  // Denials are returned (and logged) by the server as {error: {...}}.
  if (data && !Array.isArray(data) && typeof data === "object" && data.error) throw new Error(data.error.message);
  return data;
}

// Suspicious / denied attempts recorded by the database and the gateway.
const ATTEMPT_LABELS = {
  "admin.function_denied": "Akun non-admin memanggil fungsi admin",
  "event.other_user_access": "Membuka event keamanan milik orang lain",
  "event.other_user_acknowledge": "Mengonfirmasi event milik orang lain",
  "ransom.other_user_payment": "Mencoba membayar insiden milik orang lain",
  "gateway.unsigned_request": "Permintaan tanpa tanda tangan ke gateway",
  "gateway.forged_signature": "Tanda tangan gateway dipalsukan",
  "gateway.stale_request": "Permintaan gateway kedaluwarsa",
  "gateway.replayed_request": "Permintaan gateway diputar ulang (replay)",
  "lab.signin_not_admin": "Akun non-admin mencoba masuk Security Lab",
  "lab.signin_invalid_session": "Masuk Security Lab dengan sesi tidak sah",
};
const SOURCE_LABELS = { papay: "Papay", gateway: "Gateway", lab: "Security Lab" };

function shortAgent(ua) {
  if (!ua) return "–";
  const browser = /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox"
    : /Safari\//.test(ua) ? "Safari" : /python/i.test(ua) ? "Python" : /curl/i.test(ua) ? "curl" : "Lainnya";
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS"
    : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return os ? `${browser} · ${os}` : browser;
}

// Attack log: every simulated attack with the REAL attacker (the admin who
// launched it). Only admins ever receive this; victims see fictional indicators.
const ATTACK_TYPES = { suspicious_login: "Login mencurigakan", phishing: "Phishing", unusual_transaction: "Transaksi tidak biasa", ransomware: "Ransomware" };
const ATTACK_STATUS = { running: "Berjalan", detected: "Terdeteksi", contained: "Diisolasi", resolved: "Selesai", stopped: "Dihentikan" };

function attackOutcome(a) {
  if (a.simulation_type === "ransomware") {
    if (a.payment_status === "paid") return badge(`Dibayar ${formatIDR(a.ransom_amount)}`, "failed");
    if (a.acknowledged_at) return badge("Tidak dibayar", "success");
    if (["resolved", "stopped"].includes(a.status)) return badge("Tidak dibayar", "neutral");
    return badge("Menunggu keputusan korban", "pending");
  }
  return a.acknowledged_at ? badge("Dikonfirmasi korban", "success") : badge("Belum dikonfirmasi", "pending");
}

async function loadAttackLog() {
  const box = $("#admin-attacks");
  try {
    const rows = await rpc("admin_attack_log", { p_limit: 50 });
    $("#admin-attacks-count").textContent = rows.length ? `${fmtNum(rows.length)} serangan` : "";
    box.innerHTML = rows.length
      ? `<div class="admin-table-wrap"><table class="admin-table admin-attacks">
          <thead><tr><th scope="col">Serangan</th><th scope="col">Penyerang (ID asli)</th><th scope="col">Korban</th><th scope="col">Mulai</th><th scope="col">Status</th><th scope="col">Hasil</th></tr></thead>
          <tbody>${rows.map((a) => `<tr data-incident="${escapeHtml(a.incident_id)}">
            <td data-label="Serangan"><div class="admin-user"><strong class="mono">${escapeHtml(a.incident_id)}</strong><small class="muted">${escapeHtml(ATTACK_TYPES[a.simulation_type] || a.simulation_type)}${a.attacker_indicators?.alias ? ` · alias ${escapeHtml(a.attacker_indicators.alias)}` : ""}</small></div></td>
            <td data-label="Penyerang">${a.attacker_id
              ? `<div class="admin-user"><strong>${escapeHtml(a.attacker_email || "–")}</strong><small class="muted mono" title="${escapeHtml(a.attacker_id)}">${escapeHtml(shortId(a.attacker_id))}</small></div>`
              : '<span class="muted">Tidak tercatat</span>'}</td>
            <td data-label="Korban"><div class="admin-user"><strong>${escapeHtml(a.victim_email || "–")}</strong><small class="muted mono" title="${escapeHtml(a.victim_id)}">${escapeHtml(shortId(a.victim_id))}</small></div></td>
            <td data-label="Mulai">${escapeHtml(formatDateTime(a.started_at))}</td>
            <td data-label="Status">${escapeHtml(ATTACK_STATUS[a.status] || a.status)}</td>
            <td data-label="Hasil">${attackOutcome(a)}</td>
          </tr>`).join("")}</tbody></table></div>`
      : emptyState("shield-check", "Belum ada serangan simulasi", "Simulasi yang dijalankan dari Security Lab akan tercatat di sini beserta admin yang meluncurkannya.");
  } catch (err) {
    box.innerHTML = emptyState("circle-alert", "Gagal memuat log penyerangan", friendlyError(err));
  }
}

async function loadAttempts() {
  const box = $("#admin-attempts");
  try {
    const rows = await rpc("admin_security_attempts", { p_limit: 50 });
    const total = rows.reduce((n, r) => n + Number(r.attempts || 1), 0);
    $("#admin-attempts-count").textContent = rows.length ? `${fmtNum(total)} percobaan` : "";
    box.innerHTML = rows.length
      ? `<div class="admin-table-wrap"><table class="admin-table admin-attempts">
          <thead><tr><th scope="col">Terakhir</th><th scope="col">Percobaan</th><th scope="col">Akun</th><th scope="col">IP</th><th scope="col">Browser</th><th scope="col">Jumlah</th></tr></thead>
          <tbody>${rows.map((a) => `<tr data-attempt="${escapeHtml(a.action)}">
            <td data-label="Terakhir">${escapeHtml(formatDateTime(a.last_seen_at))}</td>
            <td data-label="Percobaan"><div class="admin-user"><strong>${escapeHtml(ATTEMPT_LABELS[a.action] || a.action)}</strong><small class="muted">${escapeHtml(SOURCE_LABELS[a.source] || a.source)}</small></div></td>
            <td data-label="Akun">${a.user_id
              ? `<div class="admin-user"><strong>${escapeHtml(a.email || "–")}</strong><small class="muted mono" title="${escapeHtml(a.user_id)}">${escapeHtml(shortId(a.user_id))}</small></div>`
              : '<span class="muted">Tidak login</span>'}</td>
            <td data-label="IP" class="mono">${escapeHtml(a.ip || "–")}</td>
            <td data-label="Browser" title="${escapeHtml(a.user_agent || "")}">${escapeHtml(shortAgent(a.user_agent))}</td>
            <td data-label="Jumlah">${badge(`${fmtNum(a.attempts)}×`, Number(a.attempts) > 5 ? "failed" : "pending")}</td>
          </tr>`).join("")}</tbody></table></div>`
      : emptyState("shield-check", "Tidak ada percobaan mencurigakan", "Akses terlarang, tanda tangan palsu, dan login Lab oleh non-admin akan tercatat di sini.");
  } catch (err) {
    box.innerHTML = emptyState("circle-alert", "Gagal memuat log", friendlyError(err));
  }
}

const fmtNum = (v) => (v === null || v === undefined ? "–" : numberFmt.format(Number(v)));
const shortId = (id) => `${id.slice(0, 8)}…`;

function badge(text, tone) {
  return `<span class="badge badge--${tone}">${escapeHtml(text)}</span>`;
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------
function renderStats(o) {
  const items = [
    ["users", "Total pengguna", fmtNum(o.total_users), `${fmtNum(o.new_users_7d)} baru dalam 7 hari`],
    ["activity", "Pengguna aktif", fmtNum(o.active_users), `${fmtNum(o.active_users_30d)} login 30 hari terakhir`],
    ["wallet", "Total wallet", fmtNum(o.total_wallets), "Satu wallet per akun"],
    ["arrow-left-right", "Total transaksi", fmtNum(o.total_transactions), `${fmtNum(o.transactions_24h)} dalam 24 jam`],
    ["shield-alert", "Insiden keamanan", fmtNum(o.security_incidents),
      o.security_incidents === null ? "Aktif setelah integrasi Security Lab" : "Semua simulasi tercatat"],
    ["shield-check", "Setuju simulasi", fmtNum(o.consenting_users), "Pengguna aktif yang memilih ikut"],
  ];
  $("#admin-stats").innerHTML = items.map(([ic, label, value, sub]) => `
    <article class="card admin-stat">
      <span class="admin-stat-icon">${icon(ic, 20)}</span>
      <div><small>${label}</small><strong>${value}</strong><span class="admin-stat-sub">${sub}</span></div>
    </article>`).join("");
}

function renderStatus(o, latencyMs) {
  const rows = [
    ["Database", "ok", `Terhubung · ${latencyMs} ms`],
    ["Autentikasi", "ok", "Sesi admin valid"],
    ["Security Lab", config.securityLab ? "ok" : "off", config.securityLab ? "Aplikasi terpisah, tautan aktif" : "Belum diaktifkan"],
    ["Realtime alert", "off", "Tersedia di fase popup keamanan"],
  ];
  $("#admin-status").innerHTML = rows.map(([name, state, text]) => `
    <li class="admin-status-row">
      <span class="status-dot status-dot--${state}" aria-hidden="true"></span>
      <span class="admin-status-name">${name}</span>
      <span class="muted">${text}</span>
    </li>`).join("") + `<li class="admin-status-time muted">Diperbarui ${escapeHtml(formatDateTime(o.generated_at))}</li>`;
}

function renderSecurity(o) {
  const events = Array.isArray(o.recent_security_events) ? o.recent_security_events : [];
  const labLink = config.securityLab
    ? `<a class="btn btn-primary btn-sm" href="${escapeHtml(config.labAppUrl)}" target="_blank" rel="noopener">${icon("flask-conical", 16)} Buka Security Lab</a>`
    : `<button type="button" class="btn btn-outline btn-sm" disabled title="Aktifkan ENABLE_SECURITY_LAB di .env">${icon("flask-conical", 16)} Security Lab nonaktif</button>`;
  $("#admin-lab-link").innerHTML = labLink;
  $("#admin-security").innerHTML = events.length
    ? `<ul class="admin-events">${events.map((e) => `<li>
        <span>${badge("SIMULASI", "pending")} <strong>${escapeHtml(e.title)}</strong></span>
        <small class="muted">${escapeHtml(e.incident_id)} · ${escapeHtml(formatDateTime(e.created_at))}</small></li>`).join("")}</ul>`
    : emptyState("shield-check", "Belum ada event keamanan", "Riwayat simulasi dan event akan muncul di sini setelah Security Lab terhubung.");
}

async function loadOverview() {
  const started = performance.now();
  try {
    const o = await rpc("admin_overview");
    const latency = Math.round(performance.now() - started);
    renderStats(o);
    renderStatus(o, latency);
    renderSecurity(o);
  } catch (err) {
    $("#admin-stats").innerHTML = `<div class="card card-pad">${emptyState("circle-alert", "Gagal memuat ringkasan", friendlyError(err))}</div>`;
  }
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------
const state = { search: "", role: "", status: "", consent: "", offset: 0, total: 0 };

function userRow(u) {
  const consent = u.role === "admin"
    ? badge("Tidak berlaku", "neutral")
    : u.simulation_consent ? badge("Setuju", "success") : badge("Belum", "neutral");
  return `<tr>
    <td data-label="Pengguna"><div class="admin-user"><strong>${escapeHtml(u.full_name)}</strong><small class="muted">${escapeHtml(u.email)}</small></div></td>
    <td data-label="User ID"><button type="button" class="admin-id mono" data-copy="${escapeHtml(u.id)}" title="Salin ${escapeHtml(u.id)}">${escapeHtml(shortId(u.id))} ${icon("copy", 14)}</button></td>
    <td data-label="Role">${u.role === "admin" ? badge("Admin", "info") : badge("User", "neutral")}</td>
    <td data-label="Status">${u.account_status === "active" ? badge("Aktif", "success") : badge("Ditangguhkan", "failed")}</td>
    <td data-label="Simulasi">${consent}</td>
    <td data-label="Dibuat">${escapeHtml(formatDateTime(u.created_at))}</td>
    <td data-label="Login terakhir">${u.last_sign_in_at ? escapeHtml(formatDateTime(u.last_sign_in_at)) : '<span class="muted">–</span>'}</td>
  </tr>`;
}

async function loadUsers() {
  const body = $("#admin-users-body");
  body.innerHTML = `<tr><td colspan="7" class="muted admin-loading">Memuat pengguna…</td></tr>`;
  try {
    const res = await rpc("admin_list_users", {
      p_search: state.search || null,
      p_role: state.role || null,
      p_status: state.status || null,
      p_consent: state.consent === "" ? null : state.consent === "true",
      p_limit: PAGE_SIZE,
      p_offset: state.offset,
    });
    state.total = Number(res.total);
    body.innerHTML = res.users.length
      ? res.users.map(userRow).join("")
      : `<tr><td colspan="7">${emptyState("search", "Tidak ada pengguna", "Ubah kata kunci atau filter pencarian.")}</td></tr>`;
    const from = state.total ? state.offset + 1 : 0;
    const to = Math.min(state.offset + PAGE_SIZE, state.total);
    $("#admin-users-count").textContent = `${fmtNum(from)}–${fmtNum(to)} dari ${fmtNum(state.total)} pengguna`;
    $("#admin-prev").disabled = state.offset === 0;
    $("#admin-next").disabled = to >= state.total;
  } catch (err) {
    body.innerHTML = `<tr><td colspan="7">${emptyState("circle-alert", "Gagal memuat pengguna", friendlyError(err))}</td></tr>`;
  }
}

function bindUsers() {
  const form = $("#admin-user-filters");
  let timer = null;
  const apply = () => {
    state.search = $("#f-search", form).value.trim().slice(0, 100);
    state.role = $("#f-role", form).value;
    state.status = $("#f-status", form).value;
    state.consent = $("#f-consent", form).value;
    state.offset = 0;
    loadUsers();
  };
  form.addEventListener("submit", (e) => { e.preventDefault(); apply(); });
  $("#f-search", form).addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(apply, 350); });
  $$("select", form).forEach((s) => s.addEventListener("change", apply));
  $("#admin-prev").addEventListener("click", () => { state.offset = Math.max(0, state.offset - PAGE_SIZE); loadUsers(); });
  $("#admin-next").addEventListener("click", () => { state.offset += PAGE_SIZE; loadUsers(); });
  $("#admin-users-body").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-copy]");
    if (!btn) return;
    try { await navigator.clipboard.writeText(btn.dataset.copy); toast("User ID disalin", "success", 1600); }
    catch { toast(btn.dataset.copy, "info", 5000); }
  });
}

// ---------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------
async function loadAudit() {
  const list = $("#admin-audit");
  try {
    const rows = await rpc("admin_recent_audit", { p_limit: 15 });
    list.innerHTML = rows.length
      ? `<ul class="admin-audit">${rows.map((a) => `<li>
          <span class="admin-audit-icon">${icon("activity", 16)}</span>
          <div><strong>${escapeHtml(AUDIT_LABELS[a.action] || a.action)}</strong>
            <small class="muted">${escapeHtml(a.actor_email || "Sistem")}${a.target_email && a.target_email !== a.actor_email ? ` → ${escapeHtml(a.target_email)}` : ""}</small></div>
          <time class="muted" datetime="${escapeHtml(a.created_at)}">${escapeHtml(formatDateTime(a.created_at))}</time>
        </li>`).join("")}</ul>`
      : emptyState("activity", "Belum ada aktivitas", "Perubahan role dan persetujuan simulasi akan tercatat di sini.");
  } catch (err) {
    list.innerHTML = emptyState("circle-alert", "Gagal memuat log", friendlyError(err));
  }
}

export async function initAdmin() {
  bindUsers();
  $("#admin-refresh").addEventListener("click", () => Promise.all([loadOverview(), loadUsers(), loadAudit(), loadAttackLog(), loadAttempts()]));
  await Promise.all([loadOverview(), loadUsers(), loadAttackLog(), loadAttempts()]);
  await loadAudit(); // after listing users so the listing itself shows up
  hydrateIcons();
}
