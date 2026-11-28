// Authentication: Supabase email/password + Google OAuth, guards, forms.
import { supabase, friendlyError } from "./supabase.js";
import { $, $$, go, pageUrl, toast, setBusy, setFieldError, hydrateIcons, icon } from "./ui.js";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export async function getSession() {
  const { data } = await supabase.auth.getSession();
  return data.session;
}

/** Redirect to login when there is no session. Returns the user. */
export async function requireAuth() {
  const session = await getSession();
  if (!session) {
    const next = window.location.pathname.split("/").pop() + window.location.search;
    go("login.html", { next });
    return new Promise(() => {}); // halt page init while navigating
  }
  // Leave the page if the session ends in another tab.
  supabase.auth.onAuthStateChange((event) => {
    if (event === "SIGNED_OUT" && !loggingOut) go("login.html");
  });
  return session.user;
}

export async function redirectIfAuthed() {
  const session = await getSession();
  if (session) {
    go("dashboard.html");
    return new Promise(() => {});
  }
}

let loggingOut = false;

export async function logout() {
  loggingOut = true;
  await supabase.auth.signOut();
  window.location.href = pageUrl("login.html");
}

export function bindLogout(root = document) {
  root.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-logout]");
    if (!btn) return;
    btn.disabled = true;
    await logout();
  });
}

// Password eye toggles: <button data-toggle-password="#id">
export function bindPasswordToggles(root = document) {
  $$("[data-toggle-password]", root).forEach((btn) => {
    const input = $(btn.dataset.togglePassword, root);
    btn.innerHTML = icon("eye-off", 20);
    btn.setAttribute("aria-label", "Tampilkan password");
    btn.addEventListener("click", () => {
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.innerHTML = icon(show ? "eye" : "eye-off", 20);
      btn.setAttribute("aria-label", show ? "Sembunyikan password" : "Tampilkan password");
    });
  });
}

function validEmail(input) {
  const ok = EMAIL_RE.test(input.value.trim());
  setFieldError(input, ok ? "" : "Masukkan alamat email yang valid.");
  return ok;
}

function validPassword(input, { strict = true } = {}) {
  const v = input.value;
  let msg = "";
  if (!v) msg = "Password wajib diisi.";
  else if (strict && v.length < 8) msg = "Password minimal 8 karakter.";
  else if (strict && !(/[A-Za-z]/.test(v) && /[0-9]/.test(v))) msg = "Gunakan kombinasi huruf dan angka.";
  setFieldError(input, msg);
  return !msg;
}

function showFormMessage(form, text, type = "error") {
  const box = $(".form-message", form);
  if (!box) return toast(text, type);
  box.className = `form-message form-message--${type}`;
  box.innerHTML = `${icon(type === "error" ? "circle-alert" : "circle-check", 18)}<span></span>`;
  box.querySelector("span").textContent = text;
  box.hidden = false;
}

async function googleSignIn() {
  const { error } = await supabase.auth.signInWithOAuth({
    provider: "google",
    options: { redirectTo: pageUrl("dashboard.html") },
  });
  if (error) toast(friendlyError(error), "error");
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------
export async function initWelcome() {
  await redirectIfAuthed();
  $("[data-google]")?.addEventListener("click", googleSignIn);
}

export async function initLogin() {
  await redirectIfAuthed();
  bindPasswordToggles();
  $("[data-google]")?.addEventListener("click", googleSignIn);
  const form = $("#login-form");
  const email = $("#email", form);
  const password = $("#password", form);
  email.addEventListener("blur", () => email.value && validEmail(email));

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    $(".form-message", form).hidden = true;
    const ok = [validEmail(email), validPassword(password, { strict: false })].every(Boolean);
    if (!ok) return;
    const btn = $("button[type=submit]", form);
    setBusy(btn, true, "Masuk...");
    const { error } = await supabase.auth.signInWithPassword({
      email: email.value.trim().toLowerCase(),
      password: password.value,
    });
    if (error) {
      setBusy(btn, false);
      showFormMessage(form, friendlyError(error));
      return;
    }
    const next = new URLSearchParams(location.search).get("next");
    const safeNext = next && /^[a-z-]+\.html(\?[\w=&%.-]*)?$/i.test(next) ? next : "dashboard.html";
    window.location.href = pageUrl(safeNext);
  });
}

export async function initRegister() {
  await redirectIfAuthed();
  bindPasswordToggles();
  const form = $("#register-form");
  const name = $("#full_name", form);
  const email = $("#email", form);
  const password = $("#password", form);
  const terms = $("#terms", form);

  password.addEventListener("input", () => {
    const v = password.value;
    const score = [v.length >= 8, /[A-Z]/.test(v) && /[a-z]/.test(v), /[0-9]/.test(v), /[^A-Za-z0-9]/.test(v)].filter(Boolean).length;
    const meter = $(".pw-meter", form);
    meter.dataset.score = v ? String(score) : "0";
    $(".pw-meter-label", form).textContent = v ? ["Lemah", "Lemah", "Cukup", "Kuat", "Sangat kuat"][score] : "";
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    $(".form-message", form).hidden = true;
    const nameOk = name.value.trim().length >= 2 && name.value.trim().length <= 100;
    setFieldError(name, nameOk ? "" : "Nama minimal 2 karakter.");
    const termsOk = terms.checked;
    setFieldError(terms, termsOk ? "" : "Setujui syarat & ketentuan untuk melanjutkan.");
    const ok = [nameOk, validEmail(email), validPassword(password), termsOk].every(Boolean);
    if (!ok) return;

    const btn = $("button[type=submit]", form);
    setBusy(btn, true, "Mendaftarkan...");
    const { data, error } = await supabase.auth.signUp({
      email: email.value.trim().toLowerCase(),
      password: password.value,
      options: {
        data: { full_name: name.value.trim() },
        emailRedirectTo: pageUrl("dashboard.html"),
      },
    });
    setBusy(btn, false);
    if (error) return showFormMessage(form, friendlyError(error));
    // Supabase returns a user with no identities when the email already exists.
    if (data.user && Array.isArray(data.user.identities) && data.user.identities.length === 0) {
      return showFormMessage(form, "Email sudah terdaftar. Silakan login.");
    }
    if (data.session) {
      window.location.href = pageUrl("dashboard.html");
    } else {
      form.reset();
      showFormMessage(form, "Pendaftaran berhasil. Cek email Anda untuk konfirmasi, lalu login.", "success");
    }
  });
}

export async function initForgotPassword() {
  const form = $("#forgot-form");
  const email = $("#email", form);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!validEmail(email)) return;
    const btn = $("button[type=submit]", form);
    setBusy(btn, true, "Mengirim...");
    const { error } = await supabase.auth.resetPasswordForEmail(email.value.trim().toLowerCase(), {
      redirectTo: pageUrl("reset-password.html"),
    });
    setBusy(btn, false);
    // Same message whether or not the account exists (no account enumeration).
    if (error && !/rate limit/i.test(error.message)) return showFormMessage(form, friendlyError(error));
    showFormMessage(form, error ? friendlyError(error) : "Jika email terdaftar, tautan reset password telah dikirim.", error ? "error" : "success");
  });
}

export async function initResetPassword() {
  bindPasswordToggles();
  const form = $("#reset-form");
  const password = $("#password", form);
  const confirm = $("#password_confirm", form);
  const btn = $("button[type=submit]", form);

  // The recovery link signs the user in (detectSessionInUrl). Wait for it.
  let ready = Boolean(await getSession());
  supabase.auth.onAuthStateChange((event, session) => {
    if (event === "PASSWORD_RECOVERY" || session) {
      ready = true;
      btn.disabled = false;
    }
  });
  if (!ready) {
    btn.disabled = true;
    setTimeout(() => {
      if (!ready) showFormMessage(form, "Tautan reset tidak valid atau sudah kedaluwarsa. Minta tautan baru.");
    }, 2500);
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const ok = validPassword(password);
    const match = password.value === confirm.value;
    setFieldError(confirm, match ? "" : "Konfirmasi password tidak sama.");
    if (!ok || !match) return;
    setBusy(btn, true, "Menyimpan...");
    const { error } = await supabase.auth.updateUser({ password: password.value });
    setBusy(btn, false);
    if (error) return showFormMessage(form, friendlyError(error));
    showFormMessage(form, "Password berhasil diperbarui. Mengalihkan...", "success");
    setTimeout(() => go("dashboard.html"), 1200);
  });
}

export { hydrateIcons };
