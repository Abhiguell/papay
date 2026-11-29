// End-to-end browser tests for Papay.
//
// Spins up: a fresh PostgreSQL database with the real migrations, the
// test-only Supabase stand-in (mock-supabase.mjs), and a static file server
// for the app. Then drives Chromium through the main user journeys using the
// real supabase-js client.
//
// Usage (from tests/e2e):  PGHOST=/path/to/socket PGPORT=5432 node run-e2e.mjs
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { startMockSupabase, ANON_KEY } from "./mock-supabase.mjs";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const HERE = path.dirname(fileURLToPath(import.meta.url));
const APP = path.resolve(HERE, "../..");
const SHOTS = path.join(APP, "tests/screenshots");
const API_PORT = 54331;
const WEB_PORT = 8091;
const DB = "papay_e2e";
const LAB_PORT = 5801;
const LAB_CODE = "E2ELABCD";
const LAB_PYTHON = process.env.LAB_PYTHON || "python3";
const BASE = `http://localhost:${WEB_PORT}`;
fs.mkdirSync(SHOTS, { recursive: true });

// --------------------------------------------------------------- database
const psqlEnv = { ...process.env, PGUSER: "postgres" };
const psql = (args) => execFileSync("psql", ["-X", "-q", "-v", "ON_ERROR_STOP=1", ...args], { env: psqlEnv, stdio: ["ignore", "ignore", "inherit"] });
execFileSync("dropdb", ["--if-exists", DB], { env: psqlEnv });
execFileSync("createdb", [DB], { env: psqlEnv });
psql(["-d", DB, "-f", path.join(APP, "tests/sql/00_supabase_stub.sql")]);
for (const f of fs.readdirSync(path.join(APP, "supabase/migrations")).sort()) {
  psql(["-d", DB, "-f", path.join(APP, "supabase/migrations", f)]);
}
psql(["-d", DB, "-c", "alter table auth.users add column encrypted_password text"]);

// --------------------------------------------------------------- servers
const { server: api, pool } = await startMockSupabase({ port: API_PORT, database: DB, host: process.env.PGHOST });

const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".png": "image/png", ".gif": "image/gif" };
const nm = (p) => path.join(HERE, "node_modules", p);
const supabaseShim = () => `const module = { exports: {} }; const exports = module.exports;\n${fs.readFileSync(nm("@supabase/supabase-js/dist/umd/supabase.js"), "utf8")}\nexport const createClient = module.exports.createClient;\n`;
const web = http.createServer((req, res) => {
  const url = new URL(req.url, BASE);
  if (url.pathname === "/js/env.js") {
    res.writeHead(200, { "Content-Type": "text/javascript" });
    return res.end(`export default { SUPABASE_URL: "http://localhost:${API_PORT}", SUPABASE_ANON_KEY: "${ANON_KEY}", USE_EDGE_FUNCTIONS: false, ENABLE_SECURITY_LAB: true, LAB_API_URL: "http://127.0.0.1:${LAB_PORT}", LAB_REAL_PAYMENT: true };`);
  }
  let file;
  if (url.pathname.startsWith("/__fonts/")) file = nm("@fontsource/plus-jakarta-sans/files/" + path.basename(url.pathname));
  else file = path.join(APP, decodeURIComponent(url.pathname === "/" ? "/index.html" : url.pathname));
  if (!file.startsWith(APP) && !file.startsWith(HERE) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    res.writeHead(404);
    return res.end("not found");
  }
  res.writeHead(200, { "Content-Type": MIME[path.extname(file)] || "application/octet-stream" });
  fs.createReadStream(file).pipe(res);
});
await new Promise((r) => web.listen(WEB_PORT, r));

// Real Security Lab service (Flask) on loopback, with a throwaway data folder.
const labDir = fs.mkdtempSync(path.join(os.tmpdir(), "papay-lab-e2e-"));
const labProc = spawn(LAB_PYTHON, ["run_lab.py"], {
  cwd: path.join(APP, "lab-service"),
  env: { ...process.env, LAB_PORT: String(LAB_PORT), LAB_PAIRING_CODE: LAB_CODE, LAB_BASE_DIR: labDir, LAB_ALLOWED_ORIGINS: BASE },
  stdio: ["ignore", "pipe", "pipe"],
});
let labLog = "";
labProc.stdout.on("data", (d) => (labLog += d));
labProc.stderr.on("data", (d) => (labLog += d));
for (let i = 0; i < 50; i++) {
  try { if ((await fetch(`http://127.0.0.1:${LAB_PORT}/api/v1/health`)).ok) break; } catch { /* starting */ }
  await new Promise((r) => setTimeout(r, 200));
}

// --------------------------------------------------------------- browser
const browser = await chromium.launch();
const results = [];
const consoleErrors = [];
let failures = 0;

async function newPage(viewport = { width: 390, height: 844 }) {
  const ctx = await browser.newContext({ viewport, deviceScaleFactor: 1, locale: "id-ID", timezoneId: "Asia/Jakarta", permissions: ["clipboard-read", "clipboard-write"] });
  // The sandbox cannot reach the CDNs; serve the same pinned packages from npm.
  await ctx.route("https://cdn.jsdelivr.net/**", (route) => {
    const u = route.request().url();
    if (u.includes("@supabase/supabase-js@2.45.4")) return route.fulfill({ contentType: "text/javascript", body: supabaseShim() });
    if (u.includes("jsqr@1.4.0")) return route.fulfill({ contentType: "text/javascript", body: fs.readFileSync(nm("jsqr/dist/jsQR.js"), "utf8") });
    if (u.includes("qrcode-generator@1.4.4")) return route.fulfill({ contentType: "text/javascript", body: fs.readFileSync(nm("qrcode-generator/qrcode.js"), "utf8") });
    return route.abort();
  });
  await ctx.route("https://fonts.googleapis.com/**", (route) => route.fulfill({
    contentType: "text/css",
    body: [400, 500, 600, 700, 800].map((w) => `@font-face{font-family:"Plus Jakarta Sans";font-weight:${w};font-display:swap;src:url(${BASE}/__fonts/plus-jakarta-sans-latin-${w}-normal.woff2) format("woff2")}`).join("\n"),
  }));
  await ctx.route("https://fonts.gstatic.com/**", (r) => r.abort());
  const page = await ctx.newPage();
  page.on("console", (m) => m.type() === "error" && consoleErrors.push(`${page.url()}: ${m.text()}`));
  page.on("pageerror", (e) => consoleErrors.push(`${page.url()}: ${e.message}`));
  return page;
}

let page;
let lab;
async function step(name, fn) {
  try {
    await fn();
    results.push(`PASS  ${name}`);
  } catch (err) {
    failures++;
    const target = name.startsWith("lab:") && typeof lab !== "undefined" && lab ? lab : page;
    await target?.screenshot({ path: path.join(SHOTS, `FAIL-${name.replace(/[^a-z0-9]+/gi, "-").slice(0, 40)}.png`) }).catch(() => {});
    results.push(`FAIL  ${name}\n      ${String(err.message).split("\n")[0]}\n      at ${(String(err.stack || "").split("\n").find((l) => l.includes("run-e2e.mjs")) || "").trim()}`);
  }
}
const expect = (cond, msg) => { if (!cond) throw new Error(msg); };
const shot = (page, name) => page.screenshot({ path: path.join(SHOTS, `${name}.png`) });
const text = (page, sel) => page.locator(sel).first().innerText();

async function register(page, name, email, password) {
  await page.goto(`${BASE}/pages/register.html`);
  await page.fill("#full_name", name);
  await page.fill("#email", email);
  await page.fill("#password", password);
  await page.check("#terms");
  await page.click("#register-form button[type=submit]");
  await page.waitForURL("**/dashboard.html", { timeout: 8000 });
}
async function login(page, email, password) {
  await page.goto(`${BASE}/pages/login.html`);
  await page.fill("#email", email);
  await page.fill("#password", password);
  await page.click("#login-form button[type=submit]");
  await page.waitForURL("**/dashboard.html", { timeout: 8000 });
}
async function balanceText(page) {
  await page.waitForFunction(() => /Rp\s?\d/.test(document.querySelector("[data-balance]")?.textContent || ""));
  return text(page, "[data-balance]");
}

// =============================================================== journeys
page = await newPage();

await step("welcome page renders with logo, Login, Register and Google", async () => {
  await page.goto(BASE + "/");
  await page.waitForSelector(".brand-name");
  expect((await text(page, ".brand-name")) === "Papay", "brand name");
  expect(await page.locator("text=Continue with Google").isVisible(), "google button");
  await page.evaluate(() => document.fonts.ready);
  await shot(page, "01-welcome-mobile");
});

await step("protected page redirects to login without a session", async () => {
  await page.goto(`${BASE}/pages/wallet.html`);
  await page.waitForURL("**/login.html?next=wallet.html");
});

await step("login form validates and toggles password visibility", async () => {
  await page.goto(`${BASE}/pages/login.html`);
  await page.click("#login-form button[type=submit]");
  expect(await page.locator(".field.has-error").count() === 2, "two field errors on empty submit");
  await page.fill("#password", "secret123");
  await page.click("[data-toggle-password='#password']");
  expect((await page.getAttribute("#password", "type")) === "text", "password visible");
  await shot(page, "02-login-mobile");
});

await step("login with wrong password shows a friendly error", async () => {
  await page.fill("#email", "nobody@papay.test");
  await page.fill("#password", "Wrong12345");
  await page.click("#login-form button[type=submit]");
  await page.waitForSelector(".form-message--error");
  expect((await text(page, ".form-message")).includes("Email atau password salah"), "error text");
});

await step("register validates weak password and terms", async () => {
  await page.goto(`${BASE}/pages/register.html`);
  await page.fill("#full_name", "Bob Santoso");
  await page.fill("#email", "bob@papay.test");
  await page.fill("#password", "abc");
  await page.click("#register-form button[type=submit]");
  expect(await page.locator(".field.has-error").count() >= 2, "password + terms errors");
  await shot(page, "03-register-mobile");
});

await step("register Bob (creates profile + wallet via trigger), then logout", async () => {
  await register(page, "Bob Santoso", "bob@papay.test", "Rahasia123");
  expect((await balanceText(page)) === "Rp 0", "bob starts at Rp 0");
  await page.goto(`${BASE}/pages/settings.html`);
  await page.click(".logout-btn");
  await page.waitForURL("**/login.html");
});

await step("register Faris and land on an empty dashboard", async () => {
  await register(page, "Faris Akbar", "faris@papay.test", "Rahasia123");
  await page.waitForFunction(() => document.querySelector("#greeting-name")?.textContent === "Halo, Faris!");
  await page.waitForSelector("#recent-tx .empty-state");
});

await step("duplicate registration is rejected", async () => {
  const p2 = await newPage();
  await p2.goto(`${BASE}/pages/register.html`);
  await p2.fill("#full_name", "Faris Lagi");
  await p2.fill("#email", "faris@papay.test");
  await p2.fill("#password", "Rahasia123");
  await p2.check("#terms");
  await p2.click("#register-form button[type=submit]");
  await p2.waitForSelector(".form-message--error");
  expect((await text(p2, ".form-message")).includes("sudah terdaftar"), "already registered message");
  await p2.context().close();
});

await step("top up Rp 250.000 via E-Wallet DANA", async () => {
  await page.goto(`${BASE}/pages/topup.html`);
  await page.waitForFunction(() => document.querySelector("#topup-balance")?.textContent === "Rp 0");
  await shot(page, "04-topup-mobile");
  await page.click("[data-topup-method=ewallet]");
  await page.click(".chip-radio:has-text('DANA')");
  await page.fill("#tu-amount", "5000");
  await page.click(".sheet button[type=submit]");
  expect((await text(page, ".sheet .field-error")).includes("Minimal"), "min validation");
  await page.click("[data-preset='200000']");
  expect(await page.locator(".preset.is-active").count() === 1, "preset highlighted");
  await page.fill("#tu-amount", "250000");
  expect((await page.inputValue("#tu-amount")) === "250.000", "amount formatted");
  await shot(page, "05-topup-sheet-mobile");
  await page.click(".sheet button[type=submit]");
  await page.waitForSelector("[data-confirm]");
  await page.waitForTimeout(300);
  await shot(page, "06-topup-confirm-mobile");
  await page.click("[data-confirm]");
  await page.waitForURL("**/success.html?id=*");
  await page.waitForSelector(".success.is-ready");
  expect((await text(page, "[data-headline]")) === "Top Up Berhasil!", "headline");
  expect((await text(page, "[data-amount]")) === "Rp 250.000", "amount");
});

await step("dashboard shows balance, hide/show toggle, recent transaction", async () => {
  await page.goto(`${BASE}/pages/dashboard.html`);
  expect((await balanceText(page)) === "Rp 250.000", "balance 250k");
  await page.waitForSelector("#recent-tx .tx-row");
  expect((await text(page, "#recent-tx .tx-amount")) === "+Rp 250.000", "recent row amount");
  await page.waitForSelector("#notif-dot:not([hidden])");
  await page.evaluate(() => document.fonts.ready);
  await shot(page, "07-dashboard-mobile");
  await page.click("[data-toggle-balance]");
  expect((await text(page, "[data-balance]")).includes("••"), "balance hidden");
  await page.reload();
  await page.waitForSelector("[data-balance]");
  await page.waitForFunction(() => document.querySelector("[data-balance]").textContent.includes("••"));
  await page.click("[data-toggle-balance]");
  expect((await balanceText(page)) === "Rp 250.000", "balance shown again");
});

await step("QRIS: demo merchant payment of Rp 75.000", async () => {
  await page.goto(`${BASE}/pages/scan.html`);
  await page.waitForSelector("#scan-status");
  await page.waitForTimeout(400);
  await shot(page, "08-scan-mobile");
  await page.click("#scan-demo");
  await page.waitForSelector("[data-pick='KOPISENJA']");
  await page.click("[data-show-qr='KOPISENJA']");
  await page.waitForSelector(".demo-qr svg");
  await shot(page, "09-scan-demo-sheet");
  await page.click("[data-pick='KOPISENJA']");
  await page.waitForSelector("#qr-amount");
  await page.fill("#qr-amount", "999999999");
  await page.click(".sheet button[type=submit]");
  expect((await text(page, ".sheet .field-error")).length > 0, "over-limit error");
  await page.fill("#qr-amount", "75000");
  await shot(page, "10-qris-amount");
  await page.click(".sheet button[type=submit]");
  await page.waitForSelector("[data-confirm]");
  await page.click("[data-confirm]");
  await page.waitForURL("**/success.html?id=*");
  await page.waitForSelector(".success.is-ready");
  expect((await text(page, "[data-headline]")) === "Pembayaran Berhasil!", "headline");
  expect((await text(page, "[data-amount]")) === "Rp 75.000", "amount");
  expect((await text(page, "[data-rows]")).includes("Kopi Senja"), "merchant shown");
  await page.waitForTimeout(400);
  await page.evaluate(() => document.fonts.ready);
  await shot(page, "11-success-mobile");
});

await step("QRIS: scanning an uploaded QR image (PAPAY:QRIS:MINIKITA:12000)", async () => {
  const qrcode = require("qrcode-generator");
  const qr = qrcode(0, "M");
  qr.addData("PAPAY:QRIS:MINIKITA:12000");
  qr.make();
  const gif = Buffer.from(qr.createDataURL(8, 16).split(",")[1], "base64");
  const file = path.join(SHOTS, "qr-minikita.gif");
  fs.writeFileSync(file, gif);
  await page.goto(`${BASE}/pages/scan.html`);
  await page.setInputFiles("#scan-upload", file);
  await page.waitForSelector("#qr-amount");
  expect((await page.inputValue("#qr-amount")) === "12.000", "fixed amount from QR");
  expect((await text(page, ".merchant-card")).includes("Minimarket Kita"), "merchant from QR");
  await page.click(".sheet button[type=submit]");
  await page.click("[data-confirm]");
  await page.waitForURL("**/success.html?id=*");
  fs.unlinkSync(file);
});

await step("transfer: recipient lookup, self-transfer blocked, insufficient balance blocked", async () => {
  await page.goto(`${BASE}/pages/transfer.html`);
  await page.waitForFunction(() => document.querySelector("#tf-balance")?.textContent === "Rp 163.000");
  await page.fill("#recipient", "faris@papay.test");
  await page.click("#check-recipient");
  expect((await text(page, ".field-error")).includes("akun sendiri"), "self blocked");
  await page.fill("#recipient", "ghost@papay.test");
  await page.click("#check-recipient");
  await page.waitForFunction(() => document.querySelector(".field-error")?.textContent.includes("belum terdaftar"));
  await page.fill("#recipient", "bob@papay.test");
  await page.click("#check-recipient");
  await page.waitForSelector("#recipient-card:not([hidden])");
  expect((await text(page, "#recipient-card")).includes("Bob Santoso"), "recipient name");
  await page.fill("#tf-amount", "999999");
  await page.click("#transfer-form button[type=submit]");
  await page.waitForFunction(() => [...document.querySelectorAll(".field-error")].some((e) => e.textContent.includes("Saldo tidak mencukupi")));
});

await step("transfer Rp 50.000 to Bob", async () => {
  await page.fill("#tf-amount", "50000");
  await page.fill("#tf-note", "Makan siang");
  await shot(page, "12-transfer-mobile");
  await page.click("#transfer-form button[type=submit]");
  await page.waitForSelector("[data-confirm]");
  await page.click("[data-confirm]");
  await page.waitForURL("**/success.html?id=*");
  await page.waitForSelector(".success.is-ready");
  expect((await text(page, "[data-headline]")) === "Transfer Berhasil!", "headline");
});

await step("wallet page: withdraw Rp 25.000 and filter balance history", async () => {
  await page.goto(`${BASE}/pages/wallet.html`);
  expect((await balanceText(page)) === "Rp 113.000", "balance before withdraw");
  await page.waitForSelector("#balance-history .tx-row");
  await page.evaluate(() => document.fonts.ready);
  await shot(page, "13-wallet-mobile");
  await page.click("[data-filter=credit]");
  await page.waitForFunction(() => document.querySelectorAll("#balance-history .tx-row").length === 1);
  await page.click("#withdraw-btn");
  await page.fill("#wd-acc", "1234567890");
  await page.fill("#wd-amount", "25000");
  await page.click(".sheet button[type=submit]");
  await page.waitForSelector("[data-confirm]");
  await page.click("[data-confirm]");
  await page.waitForURL("**/success.html?id=*");
  await page.waitForSelector(".success.is-ready");
  expect((await text(page, "[data-rows]")).includes("Rp 88.000"), "remaining balance on success page");
});

await step("history: search, category and date filters, detail sheet", async () => {
  await page.goto(`${BASE}/pages/history.html`);
  await page.waitForFunction(() => document.querySelectorAll("#history-list .tx-row").length === 5);
  await page.evaluate(() => document.fonts.ready);
  await shot(page, "14-history-mobile");
  await page.click("[data-category=payment]");
  await page.waitForFunction(() => document.querySelectorAll("#history-list .tx-row").length === 2);
  await page.click("[data-category=all]");
  await page.fill("#history-search", "Kopi");
  await page.waitForFunction(() => document.querySelectorAll("#history-list .tx-row").length === 1);
  await page.click("#history-list .tx-row");
  await page.waitForSelector(".tx-detail");
  expect((await text(page, ".tx-detail")).includes("Kopi Senja"), "detail merchant");
  await shot(page, "15-tx-detail");
  await page.keyboard.press("Escape");
  await page.fill("#history-search", "");
  const tomorrow = new Date(Date.now() + 2 * 864e5).toISOString().slice(0, 10);
  await page.fill("#date-from", tomorrow);
  await page.dispatchEvent("#date-from", "change");
  await page.waitForSelector("#history-list .empty-state");
  await page.click("#reset-filters");
  await page.waitForFunction(() => document.querySelectorAll("#history-list .tx-row").length === 5);
});

await step("payment methods: add and delete a saved bank account", async () => {
  await page.goto(`${BASE}/pages/payment.html`);
  await page.waitForSelector("#saved-methods .empty-state");
  await page.click("#add-method");
  await page.selectOption("#pm-type", "bank");
  await page.fill("#pm-ref", "0987654321");
  await page.click(".sheet button[type=submit]");
  await page.waitForSelector("#saved-methods [data-delete]");
  await page.evaluate(() => document.fonts.ready);
  await shot(page, "16-payment-methods-mobile");
  await page.click("#saved-methods [data-delete]");
  await page.waitForSelector("#saved-methods .empty-state");
});

await step("profile: edit name and phone", async () => {
  await page.goto(`${BASE}/pages/profile.html`);
  await page.waitForFunction(() => document.querySelector("#full_name")?.value === "Faris Akbar");
  await page.fill("#phone", "12");
  await page.click("#profile-form button[type=submit]");
  await page.waitForSelector(".field.has-error");
  await page.fill("#phone", "081234567890");
  await page.fill("#full_name", "Faris Akbar Pratama");
  await page.click("#profile-form button[type=submit]");
  await page.waitForFunction(() => document.querySelector("#profile-name")?.textContent === "Faris Akbar Pratama");
  await shot(page, "17-profile-mobile");
});

await step("settings: notification preferences persist, FAQ opens", async () => {
  await page.goto(`${BASE}/pages/settings.html`);
  await page.waitForFunction(() => document.querySelector("#settings-name")?.textContent === "Faris Akbar Pratama");
  await page.evaluate(() => document.fonts.ready);
  await shot(page, "18-settings-mobile");
  await page.click("#open-notifications");
  await page.click("[data-pref=notify_promotions]");
  await page.waitForSelector(".toast--success");
  await page.reload();
  await page.click("#open-notifications");
  expect(await page.isChecked("[data-pref=notify_promotions]"), "preference persisted");
  await page.keyboard.press("Escape");
  await page.click("#open-help");
  await page.click(".faq-item summary >> nth=0");
  expect(await page.locator(".faq-item[open]").count() === 1, "faq expands");
});

await step("notifications: list, mark all read", async () => {
  await page.goto(`${BASE}/pages/notifications.html`);
  await page.waitForSelector(".notif.is-unread");
  await shot(page, "19-notifications-mobile");
  await page.click("#mark-all");
  await page.waitForFunction(() => !document.querySelector(".notif.is-unread"));
});

await step("security: change password and log in with the new one", async () => {
  await page.goto(`${BASE}/pages/settings.html`);
  await page.click("#open-security");
  await page.fill("#sec-new", "BaruSekali456");
  await page.fill("#sec-confirm", "BaruSekali456");
  await page.click(".sheet button[type=submit]");
  await page.waitForSelector(".toast--success");
  await page.click(".logout-btn");
  await page.waitForURL("**/login.html");
  await login(page, "faris@papay.test", "BaruSekali456");
});

await step("Bob sees the Rp 50.000 he received and nothing of Faris", async () => {
  const bob = await newPage();
  await login(bob, "bob@papay.test", "Rahasia123");
  expect((await balanceText(bob)) === "Rp 50.000", "bob balance");
  await bob.goto(`${BASE}/pages/history.html`);
  await bob.waitForFunction(() => document.querySelectorAll("#history-list .tx-row").length === 1);
  expect((await text(bob, "#history-list .tx-row")).includes("Faris"), "transfer_in from Faris");
  await bob.context().close();
});

await step("forgot password page responds without revealing account existence", async () => {
  const p = await newPage();
  await p.goto(`${BASE}/pages/forgot-password.html`);
  await p.fill("#email", "someone@papay.test");
  await p.click("#forgot-form button[type=submit]");
  await p.waitForSelector(".form-message--success");
  await p.context().close();
});

await step("desktop layout: sidebar navigation, no bottom nav", async () => {
  const d = await newPage({ width: 1366, height: 860 });
  await login(d, "faris@papay.test", "BaruSekali456");
  await d.waitForSelector("#recent-tx .tx-row");
  expect(await d.locator(".sidebar").isVisible(), "sidebar visible");
  expect(!(await d.locator(".bottom-nav").isVisible()), "bottom nav hidden");
  await d.evaluate(() => document.fonts.ready);
  await shot(d, "20-dashboard-desktop");
  await d.goto(`${BASE}/pages/history.html`);
  await d.waitForSelector("#history-list .tx-row");
  await shot(d, "21-history-desktop");
  await d.goto(`${BASE}/pages/wallet.html`);
  await d.waitForSelector("#balance-history .tx-row");
  await shot(d, "22-wallet-desktop");
  await d.context().close();
  const w = await newPage({ width: 1366, height: 860 });
  await w.goto(BASE + "/pages/login.html");
  await w.evaluate(() => document.fonts.ready);
  await shot(w, "23-login-desktop");
  await w.context().close();
});

await step("no horizontal overflow on any page at 360px", async () => {
  const m = await newPage({ width: 360, height: 760 });
  await login(m, "faris@papay.test", "BaruSekali456");
  for (const p of ["dashboard", "wallet", "history", "payment", "topup", "transfer", "profile", "settings", "notifications", "scan"]) {
    await m.goto(`${BASE}/pages/${p}.html`);
    await m.waitForLoadState("networkidle");
    const overflow = await m.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow <= 0, `${p} overflows by ${overflow}px`);
  }
  await m.context().close();
});


// =============================================================== Security Lab
let walletBefore;
async function labPage(name, viewport) {
  const p = viewport ? await newPage(viewport) : lab;
  await p.goto(`${BASE}/pages/lab-${name}.html`);
  return p;
}
async function selectByText(p, sel, needle) {
  const value = await p.$eval(sel, (el, n) => [...el.options].find((o) => o.textContent.includes(n))?.value, needle);
  if (!value) throw new Error(`no option containing ${needle}`);
  await p.selectOption(sel, value);
}
const waitToast = (p, re) => p.waitForFunction((src) => [...document.querySelectorAll(".toast")].some((t) => new RegExp(src).test(t.textContent)), re.source);

await step("lab: wallet snapshot before any lab activity", async () => {
  await pool.query(`select private.dev_credit_wallet('faris@papay.test', 500000, 'Saldo latihan lab')`);
  const { rows } = await pool.query(`select w.balance, (select count(*) from public.transactions t where t.wallet_id = w.id)::int as n
    from public.wallets w join public.profiles p on p.id = w.user_id where p.email = 'faris@papay.test'`);
  walletBefore = rows[0];
  expect(walletBefore, "faris wallet exists");
});

await step("lab: sidebar group + settings entry appear when enabled", async () => {
  lab = await newPage({ width: 1366, height: 900 });
  await login(lab, "faris@papay.test", "BaruSekali456");
  await lab.waitForSelector(".side-label--lab");
  expect((await lab.locator(".sidebar .side-link").allInnerTexts()).includes("File Monitoring"), "lab links in sidebar");
  await lab.goto(`${BASE}/pages/settings.html`);
  await lab.waitForSelector("#open-lab:not([hidden])");
});

await step("lab: pairing rejects a wrong code, then connects", async () => {
  await labPage("overview");
  await lab.waitForSelector("#pair-form");
  await lab.evaluate(() => document.fonts.ready);
  await shot(lab, "30-lab-pairing-desktop");
  await lab.fill("#pair-code", "WRONGONE");
  await lab.click("#pair-form button[type=submit]");
  await waitToast(lab, /incorrect/);
  await lab.fill("#pair-code", LAB_CODE.toLowerCase());
  await lab.click("#pair-form button[type=submit]");
  await lab.waitForSelector(".conn.is-online");
  await lab.waitForSelector("#new-session");
});

await step("lab: create a session and run the full lifecycle with a backup", async () => {
  await lab.click("#new-session");
  await lab.fill("#ns-name", "Finance team exercise");
  await lab.fill("#ns-count", "999");
  await lab.click(".sheet button[type=submit]");
  await lab.waitForSelector(".sheet .field.has-error");
  await lab.fill("#ns-count", "12");
  await lab.fill("#ns-seed", "7");
  expect(await lab.locator("#ns-access option").count() === 5 && await lab.locator("#ns-response option").count() === 5, "scenario selects");
  await lab.click(".sheet button[type=submit]");
  await lab.waitForSelector(".session-card [data-step=generate]");
  await lab.click(".session-card [data-step=generate]");
  await lab.waitForSelector(".session-card [data-step=backup]");
  await lab.click(".session-card [data-step=backup]");
  await lab.waitForSelector(".session-card [data-step=backup]", { state: "detached" });
  await lab.waitForSelector(".session-card [data-step=access]");
  expect((await text(lab, ".session-card")).includes("Entry: Phishing email attachment"), "entry scenario shown");
  await lab.click(".session-card [data-run-all]");
  await lab.click("[data-yes]");
  await lab.waitForFunction(() => document.querySelector(".session-card .status")?.textContent.includes("Recovered"), null, { timeout: 15000 });
  await lab.waitForFunction(() => document.querySelectorAll(".tile-value")[4]?.textContent === "100%");
  await lab.waitForSelector("#chart-sessions svg path.bar");
  await lab.waitForSelector("#chart-severity svg path.bar");
});

await step("lab: second session without backup, stopped at the incident", async () => {
  await lab.click("#new-session");
  await lab.fill("#ns-name", "No backup drill");
  await lab.fill("#ns-count", "6");
  await lab.click(".sheet button[type=submit]");
  await lab.waitForSelector(".session-card:first-child [data-step=generate]");
  for (const st of ["generate", "access", "discover", "analyze", "impact", "detect", "notify"]) {
    await lab.click(`.session-card:first-child [data-step=${st}]`);
    const next = { generate: "access", access: "discover", discover: "analyze", analyze: "impact", impact: "detect", detect: "notify", notify: "recover" }[st];
    await lab.waitForSelector(`.session-card:first-child [data-step=${next}]`);
  }
  // Notification raises the ransom pop-up; closing it postpones the decision.
  await lab.waitForSelector(".ransom-title");
  expect(/training simulation/i.test(await lab.locator(".sheet").last().innerText()), "pop-up labelled as training");
  await lab.keyboard.press("Escape");
  await lab.waitForSelector(".sheet-backdrop", { state: "detached" });
  await lab.evaluate(() => document.fonts.ready);
  await lab.evaluate(() => window.scrollTo(0, 0));
  await lab.waitForTimeout(300);
  await shot(lab, "31-lab-overview-desktop");
  await lab.locator("#chart-sessions svg rect[fill=transparent]").first().hover();
  await lab.waitForSelector("#chart-sessions .chart-tip:not([hidden])");
  await lab.click("#chart-sessions .chart-toggle");
  await lab.waitForSelector("#chart-sessions .table-wrap:not([hidden]) td");
});

await step("lab: incidents page shows lifecycle, incident, alert, simulated notice, timeline", async () => {
  await labPage("incidents");
  await lab.waitForSelector(".notice-sim");
  const notice = await text(lab, ".notice-sim");
  expect(/Training simulation/i.test(notice) && notice.includes("SIMULATION ONLY") && notice.includes("(training)"), "notice labelled as simulation");
  expect((await text(lab, "#view")).includes("Attack entry point"), "entry point card");
  expect((await text(lab, "#view")).includes("Look-alike sender domain"), "red flags listed");
  expect(!(await lab.locator(".ransom-title").count()), "postponed demand does not pop up again in this tab");
  expect((await text(lab, ".lab-grid")).includes("Simulated ransomware incident"), "incident listed");
  expect(await lab.locator(".timeline .feed-item").count() > 10, "timeline populated");
  await lab.selectOption("#stage", "detect");
  await lab.waitForFunction(() => [...document.querySelectorAll(".timeline .feed-meta")].every((m) => m.textContent.includes("detect")));
  await lab.selectOption("#stage", "all");
  await lab.waitForSelector(".notice-sim");
  await lab.evaluate(() => document.fonts.ready);
  await shot(lab, "32-lab-incidents-desktop");
});

await step("lab: file monitoring shows mismatches, scan and document preview", async () => {
  await labPage("monitoring");
  await lab.waitForSelector("tr[data-doc]");
  expect(await lab.locator("tr[data-doc]").count() === 6, "6 docs in no-backup session");
  expect((await text(lab, "tbody")).includes("Locked (simulated)"), "locked status shown");
  await lab.click("#scan");
  await waitToast(lab, /6 mismatched/);
  await lab.waitForSelector("tr[data-doc]");
  await lab.click("tr[data-doc] >> nth=0");
  await lab.waitForSelector(".doc-preview");
  expect((await text(lab, ".doc-preview")).includes("SIMULATED LOCK - PAPAY SECURITY LAB"), "marker visible in preview");
  expect((await text(lab, ".doc-preview")).includes("No encryption was performed"), "marker explains no encryption");
  await shot(lab, "33-lab-monitoring-preview");
  await lab.keyboard.press("Escape");
});

await step("lab: recovery without a backup fails and is reported", async () => {
  await labPage("recovery");
  await lab.waitForSelector("#lab-session");
  await lab.waitForSelector("[data-step=recover]:not([disabled])");
  expect((await text(lab, "#view")).includes("No backup exists"), "warning about missing backup");
  await lab.click("[data-step=recover]");
  await lab.waitForFunction(() => document.querySelectorAll("#view tbody tr").length === 6);
  expect((await text(lab, "#view tbody")).includes("No backup"), "no_backup results");
  await selectByText(lab, "#lab-session", "Finance team exercise");
  await lab.waitForFunction(() => document.querySelectorAll("#view tbody tr").length >= 12);
  expect(await lab.locator("#view tbody .status--good").count() >= 12, "restored rows marked good");
  await lab.click("[data-verify]");
  await waitToast(lab, /Backup verified/);
  await lab.evaluate(() => document.fonts.ready);
  await shot(lab, "34-lab-recovery-desktop");
});

await step("lab: mock payment pending -> confirmed / failed, validation", async () => {
  await labPage("payment");
  await lab.waitForSelector("#pay-form");
  await lab.fill("#pay-amount", "0");
  await lab.click("#pay-form button[type=submit]");
  await lab.waitForSelector("#pay-form .field.has-error");
  await lab.fill("#pay-amount", "1500");
  await selectByText(lab, "#pay-session", "No backup drill");
  await lab.click("#pay-form button[type=submit]");
  await lab.waitForSelector("[data-action=confirm]");
  await lab.click("[data-action=confirm]");
  await lab.waitForFunction(() => document.querySelector("#history tbody")?.textContent.includes("Confirmed"));
  await lab.fill("#pay-amount", "250");
  await lab.click("#pay-form button[type=submit]");
  await lab.waitForSelector("[data-action=fail]");
  await lab.click("[data-action=fail]");
  await lab.waitForFunction(() => document.querySelector("#history tbody")?.textContent.includes("Failed"));
  expect(/^PLAB-\d{6}-[A-F0-9]{6}$/.test(await text(lab, "#history tbody td.mono")), "reference format");
  await lab.evaluate(() => document.fonts.ready);
  await shot(lab, "35-lab-payment-desktop");
});

await step("lab: reports page and JSON/CSV exports", async () => {
  await labPage("reports");
  await lab.waitForSelector("#lab-session");
  await selectByText(lab, "#lab-session", "Finance team exercise");
  await lab.waitForFunction(() => document.querySelector("#view h2")?.textContent === "Finance team exercise");
  await lab.waitForSelector("#det-chart svg");
  let [dl] = await Promise.all([lab.waitForEvent("download"), lab.click("#view [data-name$='-documents.csv']")]);
  const csv = fs.readFileSync(await dl.path(), "utf8").trim().split("\n");
  expect(csv.length === 13 && csv[0].startsWith("filename,doc_type"), `documents csv rows ${csv.length}`);
  expect(csv.slice(1).every((l) => l.endsWith(",restored,backup")), "all restored from backup");
  [dl] = await Promise.all([lab.waitForEvent("download"), lab.click("#view [data-name$='.json']")]);
  const rep = JSON.parse(fs.readFileSync(await dl.path(), "utf8"));
  expect(rep.recovery.success_rate === 1 && rep.disclaimer.includes("synthetic"), "json report");
  [dl] = await Promise.all([lab.waitForEvent("download"), lab.click("[data-name='papay-lab-summary.csv']")]);
  expect(fs.readFileSync(await dl.path(), "utf8").split("\n")[0].startsWith("session_id"), "summary csv");
  await lab.evaluate(() => document.fonts.ready);
  await shot(lab, "36-lab-reports-desktop");
});


await step("lab: ransom pop-up -> real Papay payment -> partial decryptor -> refund", async () => {
  // Prepare a session through the lab API (same service the UI uses).
  const call = async (method, p, body, token) => {
    const r = await fetch(`http://127.0.0.1:${LAB_PORT}/api/v1${p}`, {
      method, headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const j = await r.json();
    if (!r.ok) throw new Error(`${p}: ${JSON.stringify(j)}`);
    return j;
  };
  const { token } = await call("POST", "/pair", { code: LAB_CODE });
  const { session } = await call("POST", "/sessions", { name: "Ransom drill", document_count: 5, seed: 11,
    access_vector: "compromised_credentials", attacker_response: "partial" }, token);
  for (const st of ["generate", "backup", "access", "discover", "analyze", "impact", "detect", "notify"]) {
    await call("POST", `/sessions/${session.id}/steps/${st}`, {}, token);
  }
  const before = (await pool.query(`select w.balance from public.wallets w join public.profiles p on p.id = w.user_id where p.email = 'faris@papay.test'`)).rows[0].balance;

  // The demand pops up on the Incidents page.
  await lab.goto(`${BASE}/pages/lab-incidents.html?session=${session.id}`);
  await lab.waitForSelector(".ransom-title");
  const popup = await lab.locator(".sheet").last().innerText();
  expect(popup.includes("Rp 125.000") && popup.includes("deducts"), `demand shown in Rupiah with warning: ${popup.slice(0, 200)}`);
  await lab.evaluate(() => document.fonts.ready);
  await shot(lab, "39-lab-ransom-popup");
  await lab.click("[data-pay]");

  // Papay's own QRIS page, training merchant, fixed amount, warning.
  await lab.waitForURL("**/scan.html?*merchant=SECLABTRAIN*");
  await lab.waitForSelector("#qr-amount");
  expect((await lab.inputValue("#qr-amount")) === "125.000", "amount fixed from demand");
  expect((await lab.locator(".sheet").last().innerText()).includes("Papay Security Lab (Training)"), "training merchant");
  expect(await lab.locator(".sheet .hint-box--warn").count() === 1, "training warning");
  await shot(lab, "40-papay-training-payment");
  await lab.click(".sheet button[type=submit]");
  await lab.waitForSelector("[data-confirm]");
  expect((await lab.locator(".sheet").last().innerText()).includes("memotong saldo Papay"), "confirm warns about Papay balance");
  await lab.click("[data-confirm]");
  await lab.waitForURL("**/success.html?*lab_session=*");
  await lab.waitForSelector(".success.is-ready");
  expect((await text(lab, "[data-headline]")) === "Simulasi Tebusan Dibayar", "training success headline");
  await lab.evaluate(() => document.fonts.ready);
  await shot(lab, "41-papay-ransom-success");

  // Back to the lab: the payment is recorded and the attacker responds.
  await lab.click("[data-lab-return]");
  await lab.waitForSelector(".ransom-title");
  const outcome = await lab.locator(".sheet").last().innerText();
  expect(outcome.includes("only partly worked") && outcome.includes("3 of 5"), `partial outcome: ${outcome.slice(0, 160)}`);
  expect(outcome.includes("not verified"), "papay payment marked unverified");
  await shot(lab, "42-lab-ransom-outcome");
  await lab.keyboard.press("Escape");
  await lab.waitForFunction(() => document.querySelector("#view")?.textContent.includes("Partial decryption"));
  expect(!new URL(lab.url()).searchParams.get("paid_tx"), "return params cleaned from URL");

  const after = (await pool.query(`select w.balance from public.wallets w join public.profiles p on p.id = w.user_id where p.email = 'faris@papay.test'`)).rows[0].balance;
  expect(before - after === 125000, `balance debited by demand (${before} -> ${after})`);

  // Reload must not record the payment twice.
  await lab.reload();
  await lab.waitForSelector("#view .lab-table");
  const demands = await call("GET", `/sessions/${session.id}/demands`, null, token);
  expect(demands.demands.length === 1 && demands.demands[0].channel === "papay" && demands.demands[0].payment_verified === false, "one unverified papay demand");
  expect(demands.restored_by_decryptor === 3, "3 files restored by decryptor");

  // Backup restores the rest; report shows the comparison.
  await lab.goto(`${BASE}/pages/lab-recovery.html?session=${session.id}`);
  await lab.waitForSelector("[data-step=recover]:not([disabled])");
  await lab.click("[data-step=recover]");
  await lab.waitForFunction(() => document.querySelectorAll("#view tbody tr").length >= 6);
  expect((await text(lab, "#view")).includes("Attacker's decryptor"), "decryptor rows labelled");
  await lab.goto(`${BASE}/pages/lab-reports.html?session=${session.id}`);
  await lab.waitForSelector("#det-chart svg");
  const rep = await text(lab, "#view");
  expect(rep.includes("Pay vs restore") && rep.includes("Compromised credentials") && rep.includes("not verified"), "report sections");
  await shot(lab, "43-lab-report-pay-vs-restore");

  // Refund the training payment from Papay's own history.
  await lab.goto(`${BASE}/pages/history.html`);
  await lab.waitForSelector("#history-list .tx-row");
  await lab.click("#history-list .tx-row:has-text('Simulasi tebusan')");
  await lab.waitForSelector("[data-refund]");
  await lab.waitForTimeout(350);
  await shot(lab, "44-papay-refund-training");
  await lab.click("[data-refund]");
  await waitToast(lab, /dikembalikan ke saldo Papay/);
  await lab.waitForSelector("#history-list .tx-row:has-text('Refund simulasi tebusan')");
  await lab.click("#history-list .tx-row:has-text('Simulasi tebusan (training)')");
  await lab.waitForSelector("[data-refund-box] .hint-box:has-text('sudah dikembalikan')");
  await lab.keyboard.press("Escape");
});

await step("lab: mobile layout with tabs, no overflow on any lab page", async () => {
  const m = await newPage({ width: 360, height: 780 });
  await login(m, "faris@papay.test", "BaruSekali456");
  await m.goto(`${BASE}/pages/lab-overview.html`);
  await m.waitForSelector("#pair-form");
  await m.fill("#pair-code", LAB_CODE);
  await m.click("#pair-form button[type=submit]");
  await m.waitForSelector(".session-card");
  expect(await m.locator(".lab-tabs").isVisible(), "tabs visible on mobile");
  await m.evaluate(() => document.fonts.ready);
  await shot(m, "37-lab-overview-mobile");
  for (const p of ["overview", "monitoring", "incidents", "payment", "recovery", "reports"]) {
    await m.goto(`${BASE}/pages/lab-${p}.html`);
    await m.waitForLoadState("networkidle");
    await m.waitForTimeout(150);
    const overflow = await m.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow <= 0, `lab-${p} overflows by ${overflow}px`);
  }
  await m.goto(`${BASE}/pages/lab-incidents.html`);
  await m.waitForSelector(".notice-sim");
  await shot(m, "38-lab-incidents-mobile");
  await m.context().close();
});

await step("lab: disabled flag hides the lab and redirects lab URLs", async () => {
  const d = await newPage({ width: 1366, height: 860 });
  await d.context().route("**/js/env.js", (r) => r.fulfill({ contentType: "text/javascript",
    body: `export default { SUPABASE_URL: "http://localhost:${API_PORT}", SUPABASE_ANON_KEY: "${ANON_KEY}", USE_EDGE_FUNCTIONS: false };` }));
  await login(d, "faris@papay.test", "BaruSekali456");
  expect(!(await d.locator(".side-label--lab").count()), "no lab group");
  await d.goto(`${BASE}/pages/lab-overview.html`);
  await d.waitForURL("**/dashboard.html");
  await d.context().close();
});

await step("lab: wallet balance restored; only training payment + refund recorded", async () => {
  const { rows } = await pool.query(`select w.balance, (select count(*) from public.transactions t where t.wallet_id = w.id)::int as n
    from public.wallets w join public.profiles p on p.id = w.user_id where p.email = 'faris@papay.test'`);
  // Only the training payment and its refund may touch the wallet, and they cancel out.
  expect(rows[0].balance === walletBefore.balance, `balance changed: ${walletBefore.balance} -> ${rows[0].balance}`);
  const { rows: extra } = await pool.query(`select t.transaction_type, t.description from public.transactions t
    join public.wallets w on w.id = t.wallet_id join public.profiles p on p.id = w.user_id
    where p.email = 'faris@papay.test' order by t.created_at desc limit ${rows[0].n - walletBefore.n}`);
  expect(rows[0].n - walletBefore.n === 2, `expected exactly 2 lab transactions, got ${rows[0].n - walletBefore.n}`);
  expect(extra.some((t) => t.transaction_type === "refund") && extra.some((t) => t.description.startsWith("Simulasi tebusan")), "only training payment + refund");
  await lab.context().close();
});

await step("database ledger matches wallet balances", async () => {
  const { rows } = await pool.query(`
    select count(*)::int as bad from public.wallets w
     where w.balance <> coalesce((select sum(case when direction = 'credit' then amount else -amount end)
                                   from public.transactions x where x.wallet_id = w.id), 0)`);
  expect(rows[0].bad === 0, "ledger mismatch");
});

await step("no console or page errors", async () => {
  const relevant = consoleErrors.filter((e) => !/Failed to load resource: the server responded with a status of 4\d\d/.test(e));
  expect(relevant.length === 0, relevant.slice(0, 5).join(" | "));
});

// --------------------------------------------------------------- report
await browser.close();
labProc.kill();
fs.rmSync(labDir, { recursive: true, force: true });
api.close();
web.close();
await pool.end();
console.log(results.join("\n"));
console.log(`\n${results.length - failures}/${results.length} passed. Screenshots: tests/screenshots/`);
if (consoleErrors.length) console.log("console:", consoleErrors.slice(0, 10));
if (failures && labLog) console.log("lab service log (tail):\n" + labLog.split("\n").slice(-15).join("\n"));
process.exit(failures ? 1 : 0);
