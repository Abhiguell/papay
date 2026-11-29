// Payments: payment-method hub, QRIS scanner + payment, top up, transfer.
import { supabase, friendlyError } from "./supabase.js";
import {
  $, $$, icon, toast, formatIDR, openSheet, confirmSheet, setBusy, setFieldError,
  bindAmountInput, parseAmount, newIdempotencyKey, escapeHtml, initials, go, emptyState,
} from "./ui.js";
import { fetchWallet, walletOperation } from "./wallet.js";

// ---------------------------------------------------------------------------
// Shared amount validation
// ---------------------------------------------------------------------------
function amountError(digits, { min, max, balance } = {}) {
  if (!digits) return "Masukkan nominal.";
  const n = Number(digits);
  if (n < min) return `Minimal ${formatIDR(min)}.`;
  if (n > max) return `Maksimal ${formatIDR(max)}.`;
  if (balance !== undefined && n > Number(balance)) return "Saldo tidak mencukupi.";
  return "";
}

function loadScript(src, globalName) {
  if (window[globalName]) return Promise.resolve(window[globalName]);
  return new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = src;
    s.async = true;
    s.onload = () => resolve(window[globalName]);
    s.onerror = () => reject(new Error(`Gagal memuat ${globalName}`));
    document.head.appendChild(s);
  });
}
const loadJsQR = () => loadScript("https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.js", "jsQR");
const loadQRGen = () => loadScript("https://cdn.jsdelivr.net/npm/qrcode-generator@1.4.4/qrcode.js", "qrcode");

// ---------------------------------------------------------------------------
// Payment methods hub + saved methods management
// ---------------------------------------------------------------------------
const METHOD_LABEL = { ewallet: "E-Wallet", bank: "Rekening Bank", virtual_account: "Virtual Account", card: "Kartu Debit/Kredit" };
const PROVIDERS = {
  ewallet: ["GoPay", "OVO", "DANA", "ShopeePay", "LinkAja"],
  bank: ["BCA", "BNI", "BRI", "Mandiri", "CIMB Niaga", "BSI"],
  virtual_account: ["BCA", "BNI", "BRI", "Mandiri", "Permata"],
  card: ["Visa", "Mastercard", "JCB"],
};
const METHOD_ICON = { ewallet: "wallet", bank: "landmark", virtual_account: "landmark", card: "credit-card" };

export async function initPaymentMethodsPage(user) {
  const list = $("#saved-methods");

  async function load() {
    const { data, error } = await supabase.from("payment_methods").select("*").order("created_at", { ascending: false });
    if (error) {
      list.innerHTML = emptyState("circle-alert", "Gagal memuat", friendlyError(error));
      return;
    }
    list.innerHTML = data.length
      ? data.map((m) => `<div class="menu-row">
          <span class="menu-icon">${icon(METHOD_ICON[m.method_type], 20)}</span>
          <span class="menu-text"><strong>${escapeHtml(m.provider_name)}</strong><small>${METHOD_LABEL[m.method_type]} · ****${escapeHtml(m.account_reference.slice(-4))}</small></span>
          <button type="button" class="icon-btn icon-btn--danger" data-delete="${m.id}" aria-label="Hapus ${escapeHtml(m.provider_name)}">${icon("trash", 18)}</button>
        </div>`).join("")
      : emptyState("credit-card", "Belum ada metode tersimpan", "Simpan rekening atau e-wallet untuk mempercepat transaksi.");
  }

  list.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-delete]");
    if (!btn) return;
    btn.disabled = true;
    const { error } = await supabase.from("payment_methods").delete().eq("id", btn.dataset.delete);
    if (error) { btn.disabled = false; return toast(friendlyError(error), "error"); }
    toast("Metode pembayaran dihapus", "success");
    load();
  });

  $("#add-method").addEventListener("click", () => {
    const form = document.createElement("form");
    form.className = "stack";
    form.noValidate = true;
    form.innerHTML = `
      <div class="field"><label for="pm-type">Jenis</label>
        <div class="input-wrap">${icon("credit-card", 20)}<select id="pm-type">${Object.entries(METHOD_LABEL).map(([k, v]) => `<option value="${k}">${v}</option>`).join("")}</select></div></div>
      <div class="field"><label for="pm-provider">Penyedia</label>
        <div class="input-wrap">${icon("landmark", 20)}<select id="pm-provider"></select></div></div>
      <div class="field"><label for="pm-ref" id="pm-ref-label">Nomor akun</label>
        <div class="input-wrap">${icon("key", 20)}<input id="pm-ref" inputmode="numeric" autocomplete="off" maxlength="20"></div>
        <p class="field-hint" id="pm-hint"></p></div>
      <button type="submit" class="btn btn-primary btn-block">Simpan</button>`;
    const sheet = openSheet({ title: "Tambah Metode Pembayaran", body: form });
    const type = $("#pm-type", form);
    const provider = $("#pm-provider", form);
    const ref = $("#pm-ref", form);
    const sync = () => {
      provider.innerHTML = PROVIDERS[type.value].map((p) => `<option>${p}</option>`).join("");
      const isCard = type.value === "card";
      $("#pm-ref-label", form).textContent = isCard ? "4 digit terakhir kartu" : type.value === "ewallet" ? "Nomor HP terdaftar" : "Nomor rekening / VA";
      $("#pm-hint", form).textContent = isCard ? "Demi keamanan, Papay hanya menyimpan 4 digit terakhir." : "6-20 digit angka.";
      ref.maxLength = isCard ? 4 : 20;
      ref.value = "";
    };
    type.addEventListener("change", sync);
    sync();
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const v = ref.value.replace(/\D/g, "");
      const ok = type.value === "card" ? /^[0-9]{4}$/.test(v) : /^[0-9]{6,20}$/.test(v);
      setFieldError(ref, ok ? "" : type.value === "card" ? "Masukkan 4 digit." : "Masukkan 6-20 digit angka.");
      if (!ok) return;
      const btn = $("button[type=submit]", form);
      setBusy(btn, true, "Menyimpan...");
      const { error } = await supabase.from("payment_methods").insert({
        user_id: user.id, method_type: type.value, provider_name: provider.value, account_reference: v,
      });
      setBusy(btn, false);
      if (error) {
        return toast(/duplicate|unique/i.test(error.message) ? "Metode ini sudah tersimpan." : friendlyError(error), "error");
      }
      sheet.close();
      toast("Metode pembayaran disimpan", "success");
      load();
    });
  });

  await load();
}

// ---------------------------------------------------------------------------
// QRIS
// ---------------------------------------------------------------------------
/** Papay demo QR payload: PAPAY:QRIS:<MERCHANT_CODE>[:<AMOUNT>] */
export function parseQrPayload(text) {
  const m = /^PAPAY:QRIS:([A-Z0-9]{4,20})(?::([0-9]{1,9}))?$/i.exec(String(text || "").trim());
  if (!m) return null;
  return { code: m[1].toUpperCase(), amount: m[2] ? String(Number(m[2])) : "" };
}

async function fetchMerchant(code) {
  // "*" so the optional is_training column (migration 0004) comes along when present.
  const { data, error } = await supabase.from("merchants").select("*").eq("code", code).maybeSingle();
  if (error) throw new Error(friendlyError(error));
  return data;
}

async function openQrisPayment(qr, { onCancel, labReturn } = {}) {
  let merchant, wallet;
  try {
    [merchant, wallet] = await Promise.all([fetchMerchant(qr.code), fetchWallet()]);
  } catch (err) {
    toast(err.message, "error");
    return onCancel?.();
  }
  if (!merchant) {
    toast("QR tidak dikenali sebagai merchant Papay.", "error");
    return onCancel?.();
  }

  const fixed = Boolean(qr.amount);
  const form = document.createElement("form");
  form.className = "stack";
  form.noValidate = true;
  form.innerHTML = `
    <div class="merchant-card">
      <span class="merchant-avatar">${icon("store", 24)}</span>
      <span><strong>${escapeHtml(merchant.name)}</strong><small>${escapeHtml(merchant.category)} · ${escapeHtml(merchant.city)}</small><small class="mono">NMID ${escapeHtml(merchant.code)}</small></span>
    </div>
    <div class="field"><label for="qr-amount">Nominal pembayaran</label>
      <div class="input-wrap input-wrap--amount input-wrap--xl"><span class="prefix">Rp</span><input id="qr-amount" placeholder="0" autocomplete="off" ${fixed ? "readonly" : ""}></div>
      <p class="field-hint">Saldo Papay: <strong>${formatIDR(wallet.balance)}</strong></p></div>
    ${merchant.is_training ? `<p class="hint-box hint-box--warn">${icon("triangle-alert", 18)}<span>Ini pembayaran simulasi tebusan dari Papay Security Lab. Saldo Papay kamu akan terpotong, dan bisa dikembalikan sekali lewat Riwayat.</span></p>` : ""}
    <button type="submit" class="btn btn-primary btn-block">Bayar</button>`;
  let done = false;
  const sheet = openSheet({ title: "Pembayaran QRIS", body: form, onClose: () => !done && onCancel?.() });
  const amountInput = $("#qr-amount", form);
  bindAmountInput(amountInput);
  if (fixed) {
    amountInput.value = new Intl.NumberFormat("id-ID").format(Number(qr.amount));
  }

  const key = newIdempotencyKey();
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const amount = parseAmount(amountInput.value);
    const msg = amountError(amount, { min: 1000, max: 5000000, balance: wallet.balance });
    setFieldError(amountInput, msg);
    if (msg) return;
    done = true;
    sheet.close();
    const confirm = await confirmSheet({
      title: "Konfirmasi Pembayaran",
      amount,
      rows: [["Merchant", merchant.name], ["Lokasi", merchant.city], ["Metode", "QRIS - Saldo Papay"], ["Biaya layanan", "Gratis"]],
      note: merchant.is_training
        ? "Ini akan memotong saldo Papay kamu (simulasi training Security Lab). Bisa dikembalikan sekali lewat Riwayat."
        : "Pembayaran simulasi. Tidak ada dana nyata yang berpindah.",
      confirmText: "Bayar Sekarang",
    });
    if (!confirm) return onCancel?.();
    const btn = $("[data-confirm]", confirm.body);
    setBusy(btn, true);
    try {
      const tx = await walletOperation("pay_qris", { merchant_code: merchant.code, amount, idempotency_key: key });
      go("success.html", { id: tx.id, ...(merchant.is_training && labReturn ? labReturn : {}) });
    } catch (err) {
      setBusy(btn, false);
      toast(err.message, "error");
    }
  });
}

async function openDemoMerchants(onPick) {
  const { data: rows, error } = await supabase.from("merchants").select("*").order("name");
  if (error) return toast(friendlyError(error), "error");
  const data = rows.filter((m) => m.is_training !== true); // training merchants aren't scan demos
  const sheet = openSheet({
    title: "QR Demo Merchant",
    wide: true,
    body: `<p class="muted">Pilih merchant untuk mensimulasikan scan, atau tampilkan QR-nya lalu scan dari perangkat lain.</p>
      <div class="merchant-list">${data.map((m) => `<div class="merchant-row">
        <span class="merchant-avatar">${icon("store", 20)}</span>
        <span class="menu-text"><strong>${escapeHtml(m.name)}</strong><small>${escapeHtml(m.category)} · ${escapeHtml(m.city)}</small></span>
        <button type="button" class="btn btn-ghost btn-sm" data-show-qr="${m.code}" aria-label="Tampilkan QR ${escapeHtml(m.name)}">${icon("qr-code", 16)}</button>
        <button type="button" class="btn btn-primary btn-sm" data-pick="${m.code}">Bayar</button>
      </div>`).join("")}</div>
      <div class="demo-qr" hidden></div>`,
  });
  sheet.body.addEventListener("click", async (e) => {
    const pick = e.target.closest("[data-pick]");
    if (pick) {
      sheet.close();
      onPick({ code: pick.dataset.pick, amount: "" });
      return;
    }
    const show = e.target.closest("[data-show-qr]");
    if (show) {
      const box = $(".demo-qr", sheet.body);
      try {
        const qrcode = await loadQRGen();
        const qr = qrcode(0, "M");
        qr.addData(`PAPAY:QRIS:${show.dataset.showQr}`);
        qr.make();
        box.innerHTML = `${qr.createSvgTag({ cellSize: 6, margin: 2, scalable: true })}<p class="mono">PAPAY:QRIS:${escapeHtml(show.dataset.showQr)}</p>`;
        box.hidden = false;
        box.scrollIntoView({ behavior: "smooth", block: "nearest" });
      } catch (err) {
        toast(err.message, "error");
      }
    }
  });
}

export async function initScanPage() {
  const video = $("#scan-video");
  const status = $("#scan-status");
  const torchBtns = $$("[data-torch]");
  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  let stream = null;
  let scanning = false;
  let torchOn = false;

  const handlePayload = (text) => {
    const qr = parseQrPayload(text);
    if (!qr) {
      toast(/^000201/.test(text) ? "QRIS pihak lain tidak didukung pada mode simulasi. Gunakan QR demo Papay." : "QR tidak dikenali.", "error");
      return resume();
    }
    scanning = false;
    if (navigator.vibrate) navigator.vibrate(40);
    openQrisPayment(qr, { onCancel: resume });
  };

  function resume() {
    if (stream && !scanning) {
      scanning = true;
      requestAnimationFrame(tick);
    }
  }

  async function tick() {
    if (!scanning) return;
    if (video.readyState === video.HAVE_ENOUGH_DATA && window.jsQR) {
      const w = (canvas.width = video.videoWidth);
      const h = (canvas.height = video.videoHeight);
      ctx.drawImage(video, 0, 0, w, h);
      const img = ctx.getImageData(0, 0, w, h);
      const code = window.jsQR(img.data, w, h, { inversionAttempts: "dontInvert" });
      if (code?.data) return handlePayload(code.data);
    }
    setTimeout(() => requestAnimationFrame(tick), 120);
  }

  async function startCamera() {
    if (!navigator.mediaDevices?.getUserMedia) {
      status.textContent = "Kamera tidak tersedia di perangkat ini. Gunakan QR demo atau unggah gambar.";
      return;
    }
    try {
      await loadJsQR();
      stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false });
      video.srcObject = stream;
      await video.play();
      document.body.classList.add("has-camera");
      status.textContent = "Arahkan kamera ke QR yang ingin dibayar";
      const caps = stream.getVideoTracks()[0]?.getCapabilities?.() || {};
      torchBtns.forEach((b) => (b.disabled = !caps.torch));
      scanning = true;
      tick();
    } catch (err) {
      status.textContent = err.name === "NotAllowedError"
        ? "Izin kamera ditolak. Aktifkan izin kamera atau gunakan QR demo."
        : "Kamera tidak dapat dibuka. Gunakan QR demo atau unggah gambar QR.";
    }
  }

  torchBtns.forEach((btn) => btn.addEventListener("click", async () => {
    const track = stream?.getVideoTracks()[0];
    if (!track) return toast("Senter tersedia saat kamera aktif.", "info");
    try {
      torchOn = !torchOn;
      await track.applyConstraints({ advanced: [{ torch: torchOn }] });
      torchBtns.forEach((b) => b.classList.toggle("is-active", torchOn));
    } catch {
      toast("Senter tidak didukung perangkat ini.", "error");
    }
  }));

  $("#scan-upload").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      await loadJsQR();
      const bmp = await createImageBitmap(file);
      canvas.width = bmp.width;
      canvas.height = bmp.height;
      ctx.drawImage(bmp, 0, 0);
      const code = window.jsQR(ctx.getImageData(0, 0, bmp.width, bmp.height).data, bmp.width, bmp.height);
      if (!code?.data) return toast("QR tidak ditemukan pada gambar.", "error");
      scanning = false;
      handlePayload(code.data);
    } catch {
      toast("Gambar tidak dapat dibaca.", "error");
    }
  });

  $("#scan-demo").addEventListener("click", () => {
    scanning = false;
    openDemoMerchants((qr) => openQrisPayment(qr, { onCancel: resume }));
  });

  window.addEventListener("pagehide", () => stream?.getTracks().forEach((t) => t.stop()));

  // Deep link: scan.html?merchant=KOPISENJA&amount=25000
  const params = new URLSearchParams(location.search);
  if (params.get("merchant")) {
    const qr = parseQrPayload(`PAPAY:QRIS:${params.get("merchant")}${params.get("amount") ? ":" + params.get("amount") : ""}`);
    // Security Lab ransom payment: remember where to return after paying.
    const hex = /^[a-f0-9]{32}$/;
    const labReturn = hex.test(params.get("lab_session") || "") && hex.test(params.get("lab_demand") || "")
      ? { lab_session: params.get("lab_session"), lab_demand: params.get("lab_demand") } : null;
    if (qr) openQrisPayment(qr, { onCancel: resume, labReturn });
  }
  startCamera();
}

// ---------------------------------------------------------------------------
// Top up
// ---------------------------------------------------------------------------
const TOPUP_METHODS = {
  ewallet: { title: "E-Wallet", providers: PROVIDERS.ewallet, icon: "wallet" },
  bank_transfer: { title: "Bank Transfer", providers: ["BCA", "BNI", "BRI", "Mandiri"], icon: "landmark" },
  virtual_account: { title: "Virtual Account", providers: PROVIDERS.virtual_account, icon: "landmark" },
};
const PRESETS = ["50000", "100000", "200000", "500000", "1000000", "2000000"];

export async function initTopupPage() {
  let wallet = await fetchWallet();
  $("#topup-balance").textContent = formatIDR(wallet.balance);

  function openTopup(methodKey) {
    const method = TOPUP_METHODS[methodKey];
    const form = document.createElement("form");
    form.className = "stack";
    form.noValidate = true;
    form.innerHTML = `
      <fieldset class="field"><legend>Pilih ${method.title}</legend>
        <div class="chip-row chip-row--wrap">${method.providers.map((p, i) => `<label class="chip chip-radio"><input type="radio" name="provider" value="${p}" ${i === 0 ? "checked" : ""}><span>${p}</span></label>`).join("")}</div></fieldset>
      <fieldset class="field"><legend>Nominal top up</legend>
        <div class="preset-grid">${PRESETS.map((v) => `<button type="button" class="preset" data-preset="${v}">${formatIDR(v)}</button>`).join("")}</div></fieldset>
      <div class="field"><label for="tu-amount">Atau masukkan nominal</label>
        <div class="input-wrap input-wrap--amount"><span class="prefix">Rp</span><input id="tu-amount" placeholder="0" autocomplete="off"></div>
        <p class="field-hint">Minimal Rp 10.000, maksimal Rp 10.000.000</p></div>
      <button type="submit" class="btn btn-primary btn-block">Lanjutkan</button>`;
    const sheet = openSheet({ title: `Top Up via ${method.title}`, body: form });
    const amountInput = $("#tu-amount", form);
    bindAmountInput(amountInput, () => $$(".preset", form).forEach((p) => p.classList.toggle("is-active", p.dataset.preset === parseAmount(amountInput.value))));
    $$(".preset", form).forEach((btn) => btn.addEventListener("click", () => {
      amountInput.value = new Intl.NumberFormat("id-ID").format(Number(btn.dataset.preset));
      $$(".preset", form).forEach((p) => p.classList.toggle("is-active", p === btn));
      setFieldError(amountInput, "");
    }));

    const key = newIdempotencyKey();
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const amount = parseAmount(amountInput.value);
      let msg = amountError(amount, { min: 10000, max: 10000000 });
      if (!msg && Number(wallet.balance) + Number(amount) > 100000000) msg = "Saldo maksimum Rp 100.000.000.";
      setFieldError(amountInput, msg);
      if (msg) return;
      const provider = $("input[name=provider]:checked", form).value;
      sheet.close();

      const rows = [["Metode", method.title], ["Penyedia", provider], ["Biaya admin", "Gratis"]];
      if (methodKey === "virtual_account") {
        const va = `8808${String(Date.now()).slice(-10)}`;
        rows.push(["Nomor VA (simulasi)", va.replace(/(\d{4})(?=\d)/g, "$1 ")]);
      }
      const confirm = await confirmSheet({
        title: "Konfirmasi Top Up",
        amount,
        rows,
        note: "Top up simulasi diproses instan. Tidak ada dana nyata yang ditagihkan.",
        confirmText: "Top Up Sekarang",
      });
      if (!confirm) return;
      const btn = $("[data-confirm]", confirm.body);
      setBusy(btn, true, "Memproses pembayaran...");
      try {
        const tx = await walletOperation("topup", { amount, payment_method: methodKey, provider, idempotency_key: key });
        wallet = { ...wallet, balance: tx.wallet_balance };
        go("success.html", { id: tx.id });
      } catch (err) {
        setBusy(btn, false);
        toast(err.message, "error");
      }
    });
  }

  $$("[data-topup-method]").forEach((btn) => btn.addEventListener("click", () => openTopup(btn.dataset.topupMethod)));
  const preselect = new URLSearchParams(location.search).get("method");
  if (TOPUP_METHODS[preselect]) openTopup(preselect);
}

// ---------------------------------------------------------------------------
// Transfer between Papay users
// ---------------------------------------------------------------------------
export async function initTransferPage(user) {
  const form = $("#transfer-form");
  const email = $("#recipient", form);
  const amountInput = $("#tf-amount", form);
  const note = $("#tf-note", form);
  const card = $("#recipient-card");
  let wallet = await fetchWallet();
  let recipient = null;
  $("#tf-balance").textContent = formatIDR(wallet.balance);
  bindAmountInput(amountInput);
  $$("[data-quick]").forEach((b) => b.addEventListener("click", () => {
    amountInput.value = new Intl.NumberFormat("id-ID").format(Number(b.dataset.quick));
    setFieldError(amountInput, "");
  }));

  async function lookup() {
    recipient = null;
    card.hidden = true;
    const value = email.value.trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value)) {
      setFieldError(email, "Masukkan email penerima yang valid.");
      return null;
    }
    if (value === user.email?.toLowerCase()) {
      setFieldError(email, "Tidak dapat transfer ke akun sendiri.");
      return null;
    }
    const btn = $("#check-recipient");
    setBusy(btn, true, "Cek...");
    const { data, error } = await supabase.rpc("find_recipient", { p_email: value });
    setBusy(btn, false);
    if (error) { setFieldError(email, friendlyError(error)); return null; }
    const found = data?.[0];
    if (!found) { setFieldError(email, "Email belum terdaftar di Papay."); return null; }
    if (found.is_self) { setFieldError(email, "Tidak dapat transfer ke akun sendiri."); return null; }
    setFieldError(email, "");
    recipient = found;
    card.innerHTML = `<span class="avatar">${escapeHtml(initials(found.full_name))}</span>
      <span class="menu-text"><strong>${escapeHtml(found.full_name)}</strong><small>${escapeHtml(found.email)}</small></span>
      <span class="badge badge--success">${icon("check", 14)} Terverifikasi</span>`;
    card.hidden = false;
    return found;
  }

  $("#check-recipient").addEventListener("click", lookup);
  email.addEventListener("input", () => { recipient = null; card.hidden = true; });
  const preset = new URLSearchParams(location.search).get("to");
  if (preset) { email.value = preset; lookup(); }

  let key = newIdempotencyKey();
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!recipient || recipient.email !== email.value.trim().toLowerCase()) {
      if (!(await lookup())) return;
    }
    const amount = parseAmount(amountInput.value);
    const msg = amountError(amount, { min: 1000, max: 25000000, balance: wallet.balance });
    setFieldError(amountInput, msg);
    const noteOk = note.value.trim().length <= 100;
    setFieldError(note, noteOk ? "" : "Catatan maksimal 100 karakter.");
    if (msg || !noteOk) return;

    const confirm = await confirmSheet({
      title: "Konfirmasi Transfer",
      amount,
      rows: [["Penerima", recipient.full_name], ["Email", recipient.email], ["Catatan", note.value.trim() || "-"], ["Biaya", "Gratis"]],
      note: "Pastikan penerima sudah benar. Transfer simulasi tidak dapat dibatalkan.",
      confirmText: "Kirim Sekarang",
    });
    if (!confirm) return;
    const btn = $("[data-confirm]", confirm.body);
    setBusy(btn, true, "Mengirim...");
    try {
      const tx = await walletOperation("transfer", { recipient_email: recipient.email, amount, note: note.value.trim(), idempotency_key: key });
      go("success.html", { id: tx.id });
    } catch (err) {
      setBusy(btn, false);
      toast(err.message, "error");
      wallet = await fetchWallet().catch(() => wallet);
      $("#tf-balance").textContent = formatIDR(wallet.balance);
      if (/saldo/i.test(err.message)) key = newIdempotencyKey();
    }
  });
}
