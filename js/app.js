// Entry point for every page: <body data-page="..."> selects the initializer.
import { supabase, isConfigured, friendlyError, config } from "./supabase.js";
import {
  $, $$, icon, hydrateIcons, logoMark, renderShell, showConfigError, toast, openSheet, setBusy,
  setFieldError, escapeHtml, initials, txRow, emptyState, skeletonRows, formatDateTime,
} from "./ui.js";
import * as auth from "./auth.js";
import { fetchProfile, fetchWallet, fetchTransactions, unreadNotificationCount, bindBalanceCard, initWalletPage } from "./wallet.js";
import { initHistoryPage, initSuccessPage, openTransactionDetail } from "./transactions.js";
import { initPaymentMethodsPage, initScanPage, initTopupPage, initTransferPage } from "./payments.js";

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------
async function initDashboard(user) {
  const [profile, wallet] = await Promise.all([fetchProfile(user.id), fetchWallet()]);
  const first = profile.full_name.split(/\s+/)[0];
  $("#greeting-name").textContent = `Halo, ${first}!`;
  $("#side-user-name") && ($("#side-user-name").textContent = profile.full_name);
  bindBalanceCard($("#balance-card"), wallet.balance);

  unreadNotificationCount().then((n) => {
    const dot = $("#notif-dot");
    if (n > 0) { dot.hidden = false; dot.textContent = n > 9 ? "9+" : String(n); }
  });

  const list = $("#recent-tx");
  list.innerHTML = skeletonRows(3);
  try {
    const rows = await fetchTransactions({ limit: 5 });
    list.innerHTML = rows.length
      ? rows.map((tx) => txRow(tx)).join("")
      : emptyState("history", "Belum ada transaksi", "Transaksi Anda akan muncul di sini.");
    list.addEventListener("click", (e) => {
      const row = e.target.closest(".tx-row");
      if (row) openTransactionDetail(rows.find((r) => r.id === row.dataset.txId));
    });
  } catch (err) {
    list.innerHTML = emptyState("circle-alert", "Gagal memuat transaksi", friendlyError(err));
  }
}

// ---------------------------------------------------------------------------
// Profile
// ---------------------------------------------------------------------------
async function initProfile(user) {
  const form = $("#profile-form");
  let profile = await fetchProfile(user.id);
  const wallet = await fetchWallet();

  const paintHeader = () => {
    $("#profile-avatar").textContent = initials(profile.full_name);
    $("#profile-name").textContent = profile.full_name;
    $("#profile-email").textContent = profile.email;
    $("#profile-since").textContent = `Bergabung ${new Intl.DateTimeFormat("id-ID", { month: "long", year: "numeric" }).format(new Date(profile.created_at))}`;
  };
  paintHeader();
  $("#profile-wallet-id").textContent = wallet.id.slice(0, 8).toUpperCase();

  const name = $("#full_name", form);
  const phone = $("#phone", form);
  $("#email", form).value = profile.email;
  name.value = profile.full_name;
  phone.value = profile.phone || "";

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const n = name.value.trim();
    const p = phone.value.replace(/[\s-]/g, "");
    const nameOk = n.length >= 2 && n.length <= 100;
    const phoneOk = !p || /^\+?[0-9]{8,16}$/.test(p);
    setFieldError(name, nameOk ? "" : "Nama 2-100 karakter.");
    setFieldError(phone, phoneOk ? "" : "Nomor HP 8-16 digit.");
    if (!nameOk || !phoneOk) return;
    const btn = $("button[type=submit]", form);
    setBusy(btn, true, "Menyimpan...");
    const { data, error } = await supabase.from("profiles").update({ full_name: n, phone: p || null }).eq("id", user.id).select().single();
    setBusy(btn, false);
    if (error) return toast(friendlyError(error), "error");
    profile = data;
    paintHeader();
    toast("Profil berhasil diperbarui", "success");
  });
}

// ---------------------------------------------------------------------------
// Settings (security, notifications, help, about)
// ---------------------------------------------------------------------------
const FAQ = [
  ["Apakah Papay memproses uang sungguhan?", "Tidak. Papay adalah aplikasi simulasi. Seluruh top up, transfer, tarik saldo dan pembayaran QRIS tidak memindahkan dana nyata."],
  ["Bagaimana cara top up saldo?", "Buka menu Top Up, pilih E-Wallet, Bank Transfer atau Virtual Account, tentukan nominal lalu konfirmasi. Saldo masuk secara instan."],
  ["Bagaimana cara membayar dengan QRIS?", "Tekan Scan di beranda, arahkan kamera ke QR merchant Papay, masukkan nominal lalu konfirmasi. Tanpa kamera, gunakan tombol QR Demo."],
  ["Apa batas transaksi?", "Top up dan tarik saldo Rp 10.000 - Rp 10.000.000, transfer Rp 1.000 - Rp 25.000.000, QRIS Rp 1.000 - Rp 5.000.000. Saldo maksimum Rp 100.000.000."],
  ["Apakah transaksi bisa terproses dua kali?", "Tidak. Setiap transaksi memiliki kunci unik sehingga permintaan berulang tidak akan memotong saldo dua kali."],
  ["Bagaimana jika lupa password?", "Pilih Lupa password di halaman login. Tautan reset akan dikirim ke email Anda."],
];

async function initSettings(user) {
  const profile = await fetchProfile(user.id);
  $("#settings-name").textContent = profile.full_name;
  $("#settings-email").textContent = profile.email;
  $("#settings-avatar").textContent = initials(profile.full_name);
  if (config.securityLab) $("#open-lab")?.removeAttribute("hidden");

  $("#open-security").addEventListener("click", () => {
    const form = document.createElement("form");
    form.className = "stack";
    form.noValidate = true;
    form.innerHTML = `
      <p class="muted">Ganti password akun Papay Anda. Gunakan minimal 8 karakter dengan kombinasi huruf dan angka.</p>
      <div class="field"><label for="sec-new">Password baru</label>
        <div class="input-wrap">${icon("lock", 20)}<input id="sec-new" type="password" autocomplete="new-password"><button type="button" class="input-action" data-toggle-password="#sec-new"></button></div></div>
      <div class="field"><label for="sec-confirm">Konfirmasi password</label>
        <div class="input-wrap">${icon("lock", 20)}<input id="sec-confirm" type="password" autocomplete="new-password"></div></div>
      <button type="submit" class="btn btn-primary btn-block">Simpan Password</button>
      <div class="divider"></div>
      <button type="button" class="btn btn-outline btn-block" data-signout-all>${icon("log-out", 18)} Keluar dari semua perangkat</button>`;
    const sheet = openSheet({ title: "Keamanan", body: form });
    auth.bindPasswordToggles(form);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw = $("#sec-new", form);
      const cf = $("#sec-confirm", form);
      const strong = pw.value.length >= 8 && /[A-Za-z]/.test(pw.value) && /[0-9]/.test(pw.value);
      setFieldError(pw, strong ? "" : "Minimal 8 karakter, kombinasi huruf dan angka.");
      setFieldError(cf, pw.value === cf.value ? "" : "Konfirmasi tidak sama.");
      if (!strong || pw.value !== cf.value) return;
      const btn = $("button[type=submit]", form);
      setBusy(btn, true, "Menyimpan...");
      const { error } = await supabase.auth.updateUser({ password: pw.value });
      setBusy(btn, false);
      if (error) return toast(friendlyError(error), "error");
      sheet.close();
      toast("Password berhasil diperbarui", "success");
    });
    $("[data-signout-all]", form).addEventListener("click", async () => {
      await supabase.auth.signOut({ scope: "global" });
      location.href = "login.html";
    });
  });

  $("#open-notifications").addEventListener("click", () => {
    const prefs = [
      ["notify_transactions", "Transaksi", "Pemberitahuan top up, transfer dan pembayaran"],
      ["notify_security", "Keamanan", "Aktivitas login dan perubahan password"],
      ["notify_promotions", "Promo", "Penawaran dan informasi produk Papay"],
    ];
    const body = document.createElement("div");
    body.className = "stack";
    body.innerHTML = prefs.map(([k, t, d]) => `<label class="switch-row">
      <span class="menu-text"><strong>${t}</strong><small>${d}</small></span>
      <input type="checkbox" class="switch" data-pref="${k}" ${profile[k] ? "checked" : ""}>
    </label>`).join("") + `<a class="btn btn-outline btn-block" href="notifications.html">${icon("bell", 18)} Lihat semua notifikasi</a>`;
    openSheet({ title: "Notifikasi", body });
    $$("[data-pref]", body).forEach((input) => input.addEventListener("change", async () => {
      input.disabled = true;
      const { error } = await supabase.from("profiles").update({ [input.dataset.pref]: input.checked }).eq("id", user.id);
      input.disabled = false;
      if (error) { input.checked = !input.checked; return toast(friendlyError(error), "error"); }
      profile[input.dataset.pref] = input.checked;
      toast("Preferensi disimpan", "success", 1800);
    }));
  });

  $("#open-help").addEventListener("click", () => {
    openSheet({
      title: "Bantuan & FAQ",
      wide: true,
      body: `<div class="faq">${FAQ.map(([q, a]) => `<details class="faq-item"><summary>${escapeHtml(q)}${icon("chevron-down", 18)}</summary><p>${escapeHtml(a)}</p></details>`).join("")}</div>
        <p class="hint-box">${icon("mail", 18)}<span>Butuh bantuan lain? Hubungi tim dukungan melalui menu ini di versi produksi.</span></p>`,
    });
  });

  $("#open-about").addEventListener("click", () => {
    openSheet({
      title: "Tentang Papay",
      body: `<div class="about">${logoMark(64)}<h3>Papay</h3><p class="muted">Versi 1.0.0</p>
        <p>Bayar lebih mudah, hidup lebih praktis. Papay adalah dompet digital simulasi untuk pembelajaran: autentikasi Supabase, database PostgreSQL dengan Row Level Security, dan transaksi atomik.</p>
        <p class="hint-box">${icon("shield-check", 18)}<span>Semua transaksi adalah simulasi dan tidak melibatkan uang sungguhan.</span></p></div>`,
    });
  });
}

// ---------------------------------------------------------------------------
// Notifications
// ---------------------------------------------------------------------------
async function initNotifications() {
  const list = $("#notif-list");
  const ICON = { transaction: "wallet", security: "shield-check", promo: "badge-percent", info: "bell" };

  async function load() {
    list.innerHTML = skeletonRows(4);
    const { data, error } = await supabase.from("notifications").select("*").order("created_at", { ascending: false }).limit(50);
    if (error) { list.innerHTML = emptyState("circle-alert", "Gagal memuat", friendlyError(error)); return; }
    list.innerHTML = data.length
      ? data.map((n) => `<article class="notif ${n.is_read ? "" : "is-unread"}" data-id="${n.id}">
          <span class="notif-icon">${icon(ICON[n.category] || "bell", 20)}</span>
          <div class="notif-body"><h3>${escapeHtml(n.title)}</h3><p>${escapeHtml(n.message)}</p><time>${formatDateTime(n.created_at)}</time></div>
          <button type="button" class="icon-btn" data-del aria-label="Hapus notifikasi">${icon("x", 16)}</button>
        </article>`).join("")
      : emptyState("bell-off", "Tidak ada notifikasi", "Kabar terbaru tentang akun Anda akan muncul di sini.");
  }

  list.addEventListener("click", async (e) => {
    const item = e.target.closest(".notif");
    if (!item) return;
    if (e.target.closest("[data-del]")) {
      const { error } = await supabase.from("notifications").delete().eq("id", item.dataset.id);
      if (error) return toast(friendlyError(error), "error");
      item.remove();
      if (!$(".notif", list)) load();
      return;
    }
    if (item.classList.contains("is-unread")) {
      const { error } = await supabase.from("notifications").update({ is_read: true }).eq("id", item.dataset.id);
      if (!error) item.classList.remove("is-unread");
    }
  });

  $("#mark-all").addEventListener("click", async () => {
    const { error } = await supabase.rpc("mark_all_notifications_read");
    if (error) return toast(friendlyError(error), "error");
    $$(".notif.is-unread", list).forEach((n) => n.classList.remove("is-unread"));
    toast("Semua notifikasi ditandai dibaca", "success");
  });

  await load();
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------
const PUBLIC = {
  welcome: auth.initWelcome,
  login: auth.initLogin,
  register: auth.initRegister,
  forgot: auth.initForgotPassword,
  reset: auth.initResetPassword,
};
const PRIVATE = {
  dashboard: initDashboard,
  wallet: initWalletPage,
  history: initHistoryPage,
  payment: initPaymentMethodsPage,
  scan: initScanPage,
  topup: initTopupPage,
  transfer: initTransferPage,
  success: initSuccessPage,
  profile: initProfile,
  settings: initSettings,
  notifications: initNotifications,
};

// Papay Security Lab pages: loaded on demand, only when the lab is enabled.
// They talk exclusively to the local lab service, never to the wallet RPCs.
const LAB_PAGES = ["overview", "monitoring", "incidents", "payment", "recovery", "reports"];
if (config.securityLab) {
  for (const name of LAB_PAGES) {
    PRIVATE[`lab-${name}`] = (user) => import(`./lab/${name}.js`).then((m) => m.init(user));
  }
}

async function boot() {
  hydrateIcons();
  $$("[data-logo]").forEach((el) => (el.innerHTML = logoMark(Number(el.dataset.logo) || 64)));
  if (!isConfigured) return showConfigError();

  const page = document.body.dataset.page;
  try {
    if (PUBLIC[page]) return await PUBLIC[page]();
    if (page.startsWith("lab-") && !config.securityLab) {
      window.location.replace("dashboard.html");
      return;
    }
    if (PRIVATE[page]) {
      const user = await auth.requireAuth();
      renderShell(page, { lab: config.securityLab });
      auth.bindLogout();
      await PRIVATE[page](user);
      document.body.classList.add("is-loaded");
    }
  } catch (err) {
    console.error(err);
    toast(friendlyError(err), "error", 6000);
  }
}

boot();
