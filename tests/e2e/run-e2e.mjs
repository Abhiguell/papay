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
const LAB_PORT = 5801;          // Security Lab API (Flask)
const LAB_WEB_PORT = 5601;      // Security Lab frontend (separate app)
const LAB_BASE = `http://localhost:${LAB_WEB_PORT}`;
const GATEWAY_SECRET = `e2e-gateway-secret-${"x".repeat(24)}`;
const LAB_PYTHON = process.env.LAB_PYTHON || "python3";
const BASE = `http://localhost:${WEB_PORT}`;
fs.mkdirSync(SHOTS, { recursive: true });

// --------------------------------------------------------------- database
// Uses the pg driver (already needed by the mock) instead of the psql CLI, so
// the suite also runs where only a PostgreSQL server is available.
const pg = require("pg");
const pgConn = (database) => new pg.Client({ host: process.env.PGHOST, port: Number(process.env.PGPORT || 5432), user: "postgres", database });
{
  const admin = pgConn("postgres");
  await admin.connect();
  await admin.query(`drop database if exists ${DB} with (force)`);
  await admin.query(`create database ${DB}`);
  await admin.end();
  const db = pgConn(DB);
  await db.connect();
  await db.query(fs.readFileSync(path.join(APP, "tests/sql/00_supabase_stub.sql"), "utf8"));
  for (const f of fs.readdirSync(path.join(APP, "supabase/migrations")).sort()) {
    await db.query(fs.readFileSync(path.join(APP, "supabase/migrations", f), "utf8"));
  }
  await db.query("alter table auth.users add column encrypted_password text");
  await db.end();
}

// --------------------------------------------------------------- servers
const { server: api, pool } = await startMockSupabase({ port: API_PORT, database: DB, host: process.env.PGHOST, gatewaySecret: GATEWAY_SECRET });

const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".png": "image/png", ".gif": "image/gif" };
const nm = (p) => path.join(HERE, "node_modules", p);
const supabaseShim = () => `const module = { exports: {} }; const exports = module.exports;\n${fs.readFileSync(nm("@supabase/supabase-js/dist/umd/supabase.js"), "utf8")}\nexport const createClient = module.exports.createClient;\n`;
const web = http.createServer((req, res) => {
  const url = new URL(req.url, BASE);
  if (url.pathname === "/js/env.js") {
    res.writeHead(200, { "Content-Type": "text/javascript" });
    return res.end(`export default { SUPABASE_URL: "http://localhost:${API_PORT}", SUPABASE_ANON_KEY: "${ANON_KEY}", USE_EDGE_FUNCTIONS: false, ENABLE_SECURITY_LAB: true, LAB_APP_URL: "${LAB_BASE}", SECURITY_ALERTS_REALTIME: false, SECURITY_ALERT_POLL_MS: 2000 };`);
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

// Security Lab frontend: a separate static app on its own origin.
const LAB_APP = path.join(APP, "security-lab");
const labWeb = http.createServer((req, res) => {
  const url = new URL(req.url, LAB_BASE);
  if (url.pathname === "/config.js") {
    res.writeHead(200, { "Content-Type": "text/javascript" });
    return res.end(`export default { SUPABASE_URL: "http://localhost:${API_PORT}", SUPABASE_ANON_KEY: "${ANON_KEY}", LAB_API_URL: "http://127.0.0.1:${LAB_PORT}", PAPAY_URL: "${BASE}" };`);
  }
  const file = url.pathname.startsWith("/__fonts/")
    ? nm("@fontsource/plus-jakarta-sans/files/" + path.basename(url.pathname))
    : path.join(LAB_APP, decodeURIComponent(url.pathname === "/" ? "/index.html" : url.pathname));
  if (!(file.startsWith(LAB_APP) || file.startsWith(HERE)) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    res.writeHead(404);
    return res.end("not found");
  }
  res.writeHead(200, { "Content-Type": MIME[path.extname(file)] || "application/octet-stream" });
  fs.createReadStream(file).pipe(res);
});
await new Promise((r) => labWeb.listen(LAB_WEB_PORT, r));

// Real Security Lab API (Flask) on loopback. It reaches "Papay" only through
// the signed gateway route of the mock (the same gateway.js as production).
const labDir = fs.mkdtempSync(path.join(os.tmpdir(), "papay-lab-e2e-"));
const labProc = spawn(LAB_PYTHON, ["run_lab.py"], {
  cwd: path.join(APP, "lab-service"),
  env: {
    ...process.env, LAB_PORT: String(LAB_PORT), LAB_BASE_DIR: labDir, LAB_ALLOWED_ORIGINS: LAB_BASE,
    LAB_GATEWAY_URL: `http://127.0.0.1:${API_PORT}/functions/v1/security-lab-gateway`, LAB_GATEWAY_SECRET: GATEWAY_SECRET,
  },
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
// PW_CHANNEL=msedge (or chrome) drives an installed browser instead of the bundled Chromium.
const browser = await chromium.launch(process.env.PW_CHANNEL ? { channel: process.env.PW_CHANNEL } : {});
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
  // Serve fonts from the requesting page's own origin (Papay and the Lab have separate CSPs).
  await ctx.route("https://fonts.googleapis.com/**", (route) => {
    let origin = BASE;
    try { origin = new URL(route.request().frame().url()).origin; } catch { /* keep Papay */ }
    return route.fulfill({
      contentType: "text/css",
      body: [400, 500, 600, 700, 800].map((w) => `@font-face{font-family:"Plus Jakarta Sans";font-weight:${w};font-display:swap;src:url(${origin}/__fonts/plus-jakarta-sans-latin-${w}-normal.woff2) format("woff2")}`).join("\n"),
    });
  });
  await ctx.route("https://fonts.gstatic.com/**", (r) => r.abort());
  const page = await ctx.newPage();
  // Papay pages bind their buttons asynchronously and mark <body class="is-loaded">
  // when ready. Wait for it after every navigation so clicks never race the init.
  const ready = () => page.waitForSelector("body.is-loaded", { timeout: 10000 }).catch(() => {});
  const isPapay = () => page.url().startsWith(BASE);
  for (const method of ["goto", "reload"]) {
    const original = page[method].bind(page);
    page[method] = async (...args) => {
      const res = await original(...args);
      if (isPapay()) await ready();
      return res;
    };
  }
  page.on("console", (m) => m.type() === "error" && consoleErrors.push(`[${currentStep}] ${page.url()}: ${m.text()}`));
  page.on("pageerror", (e) => consoleErrors.push(`[${currentStep}] ${page.url()}: ${e.message}`));
  return page;
}

let page;
let lab;
let currentStep = "setup";
async function step(name, fn) {
  currentStep = name;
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
  await page.waitForSelector("body.is-loaded"); // dashboard finished its initial requests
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
  // The sheet focuses its first field after 60 ms; typing earlier can land in the wrong field.
  await page.waitForFunction(() => document.activeElement?.closest?.(".sheet"));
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
    // Not "networkidle": the homepage polls for security alerts.
    await m.waitForSelector("body.is-loaded");
    await m.evaluate(() => document.fonts.ready);
    const overflow = await m.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow <= 0, `${p} overflows by ${overflow}px`);
  }
  await m.context().close();
});


// =============================================================== Roles & Admin
// Call the mock Data API directly with the page's own session, the way a user
// tampering with the frontend (devtools / curl) would.
const apiAs = (p, pathname, init = {}) => p.evaluate(async ({ url, init }) => {
  const key = Object.keys(localStorage).find((k) => k.endsWith("-auth-token"));
  const token = JSON.parse(localStorage.getItem(key)).access_token;
  const res = await fetch(url, { ...init, headers: { "Content-Type": "application/json", apikey: "anon", Authorization: `Bearer ${token}`, ...(init.headers || {}) } });
  return { status: res.status, body: await res.text() };
}, { url: `http://localhost:${API_PORT}${pathname}`, init });
const waitToastMain = (p, re) => p.waitForFunction((src) => [...document.querySelectorAll(".toast")].some((t) => new RegExp(src).test(t.textContent)), re.source);
const roleOf = async (email) => (await pool.query("select role, simulation_consent from public.profiles where email = $1", [email])).rows[0];

await step("roles: a normal user is redirected away from the admin dashboard", async () => {
  await page.goto(`${BASE}/pages/admin.html`);
  await page.waitForURL("**/dashboard.html", { timeout: 8000 });
  await page.waitForSelector("body.is-loaded"); // let the dashboard finish loading before navigating on
  await page.goto(`${BASE}/pages/settings.html`);
  await page.waitForFunction(() => document.querySelector("#settings-name")?.textContent !== "-");
  expect(await page.locator("#open-admin").isHidden(), "admin entry hidden for users");
  expect(await page.locator("#open-lab").isHidden(), "lab entry hidden for users");
});

await step("roles: tampering from the browser cannot escalate or read admin data", async () => {
  const patch = await apiAs(page, "/rest/v1/profiles?email=eq.faris%40papay.test", { method: "PATCH", body: JSON.stringify({ role: "admin" }) });
  expect(patch.status === 403, `role update should be denied, got ${patch.status}`);
  const consent = await apiAs(page, "/rest/v1/profiles?email=eq.faris%40papay.test", { method: "PATCH", body: JSON.stringify({ simulation_consent: true }) });
  expect(consent.status === 403, `direct consent write should be denied, got ${consent.status}`);
  for (const fn of ["admin_overview", "admin_list_users", "admin_recent_audit", "admin_security_attempts"]) {
    const r = await apiAs(page, `/rest/v1/rpc/${fn}`, { method: "POST", body: "{}" });
    // The refusal is returned (not raised) so the attempt is logged.
    const body = JSON.parse(r.body || "null");
    expect(body?.error?.code === "forbidden" && r.body.includes("khusus admin") && !("total_users" in body),
      `${fn} should refuse a user, got ${r.status} ${r.body.slice(0, 80)}`);
  }
  const audit = await apiAs(page, "/rest/v1/audit_log", { method: "GET" });
  expect(audit.status === 403, `audit_log should be unreadable, got ${audit.status}`);
  const attemptsTable = await apiAs(page, "/rest/v1/security_attempts", { method: "GET" });
  expect(attemptsTable.status === 403, `security_attempts should be unreadable, got ${attemptsTable.status}`);
  const { rows: logged } = await pool.query(
    "select attempts, ip, user_agent from public.security_attempts where action = 'admin.function_denied' and email = 'faris@papay.test'");
  expect(logged.length === 1 && logged[0].attempts === 4, `4 attempts logged on one row, got ${JSON.stringify(logged)}`);
  expect(logged[0].ip && /Edg|Chrome|HeadlessChrome/.test(logged[0].user_agent || ""), `IP and browser recorded: ${logged[0].ip} / ${logged[0].user_agent}`);
  // Forging the cached role in page memory/storage changes nothing server-side.
  await page.evaluate(() => { try { localStorage.setItem("role", "admin"); sessionStorage.setItem("role", "admin"); } catch {} });
  await page.goto(`${BASE}/pages/admin.html`);
  await page.waitForURL("**/dashboard.html", { timeout: 8000 });
  await page.waitForSelector("body.is-loaded"); // let the dashboard finish loading before navigating on
  expect((await roleOf("faris@papay.test")).role === "user", "role unchanged in database");
});

await step("consent: user opts in to security simulations and back out", async () => {
  await page.goto(`${BASE}/pages/settings.html`);
  await page.waitForFunction(() => document.querySelector("#settings-name")?.textContent !== "-");
  await page.click("#open-simulation");
  await page.waitForSelector("[data-consent]");
  expect(!(await page.isChecked("[data-consent]")), "consent off by default");
  await shot(page, "30-consent-sheet");
  await page.click("[data-consent]");
  await waitToastMain(page, /ikut simulasi/);
  expect((await roleOf("faris@papay.test")).simulation_consent === true, "consent stored");
  await page.reload();
  await page.waitForSelector("body.is-loaded"); // handlers are bound once the page has loaded
  await page.click("#open-simulation");
  expect(await page.isChecked("[data-consent]"), "consent persisted after reload");
  await page.click("[data-consent]");
  await waitToastMain(page, /keluar dari simulasi/);
  expect((await roleOf("faris@papay.test")).simulation_consent === false, "consent revoked");
  const { rows } = await pool.query("select action from public.audit_log where action like 'simulation.consent_%' order by id");
  expect(rows.map((r) => r.action).join(",") === "simulation.consent_granted,simulation.consent_revoked", "consent changes audited");
  await page.keyboard.press("Escape");
});

await step("admin: promoted account sees the Admin Dashboard with real data", async () => {
  // Bob opts in so the consent filter has something to show.
  await pool.query("update public.profiles set simulation_consent = true, simulation_consent_at = now() where email = 'bob@papay.test'");
  await pool.query("select private.set_user_role('faris@papay.test', 'admin')");
  const admin = await newPage({ width: 1366, height: 900 });
  await login(admin, "faris@papay.test", "BaruSekali456");
  await admin.waitForSelector("body.is-loaded .sidebar a[href='admin.html']");
  await admin.click(".sidebar a[href='admin.html']");
  await admin.waitForURL("**/admin.html");
  await admin.waitForFunction(() => document.querySelectorAll("#admin-stats .admin-stat").length === 6);
  const { rows: [counts] } = await pool.query("select (select count(*) from public.profiles)::int u, (select count(*) from public.transactions)::int t");
  const stats = await admin.locator("#admin-stats").innerText();
  expect(stats.includes(`Total pengguna\n${counts.u}`), `user count shown (${counts.u})`);
  expect(stats.includes(`Total transaksi\n${counts.t.toLocaleString("id-ID")}`), "transaction count shown");
  await admin.waitForFunction(() => document.querySelectorAll("#admin-users-body tr").length >= 2);
  const table = await admin.locator("#admin-users-body").innerText();
  expect(table.includes("bob@papay.test") && table.includes("faris@papay.test"), "users listed");
  expect(!/Rp\s?\d/.test(await admin.locator("main").innerText()), "no balances on the admin page");
  await admin.fill("#f-search", "bob");
  await admin.waitForFunction(() => document.querySelectorAll("#admin-users-body tr").length === 1 && document.querySelector("#admin-users-body").textContent.includes("bob@papay.test"));
  expect((await admin.locator("#admin-users-body").innerText()).includes("Setuju"), "bob shows consent");
  await admin.fill("#f-search", "");
  await admin.selectOption("#f-role", "admin");
  await admin.waitForFunction(() => document.querySelectorAll("#admin-users-body tr").length === 1 && document.querySelector("#admin-users-body").textContent.includes("faris@papay.test"));
  await admin.selectOption("#f-role", "");
  await admin.selectOption("#f-consent", "true");
  await admin.waitForFunction(() => document.querySelectorAll("#admin-users-body tr").length === 1 && document.querySelector("#admin-users-body").textContent.includes("bob@papay.test"));
  await admin.selectOption("#f-consent", "");
  await admin.waitForSelector("#admin-attempts tr[data-attempt='admin.function_denied']");
  const attemptRow = await admin.locator("#admin-attempts tr[data-attempt='admin.function_denied']").innerText();
  expect(attemptRow.includes("Akun non-admin memanggil fungsi admin") && attemptRow.includes("faris@papay.test") && attemptRow.includes("4×"),
    `attempt log shows who, what and how often: ${attemptRow.replace(/\s+/g, " ")}`);
  await admin.locator("#admin-attempts").scrollIntoViewIfNeeded();
  await shot(admin, "33-admin-attempts");
  await admin.waitForSelector("#admin-audit .admin-audit li");
  expect((await admin.locator("#admin-audit").innerText()).includes("Pengguna menyetujui simulasi"), "audit log shown");
  await admin.evaluate(() => document.fonts.ready);
  await shot(admin, "31-admin-desktop");
  // An admin still cannot read anyone else's wallet or transactions.
  const other = await apiAs(admin, "/rest/v1/transactions?select=id,wallet_id", { method: "GET" });
  const { rows: own } = await pool.query("select count(*)::int n from public.transactions t join public.wallets w on w.id = t.wallet_id join public.profiles p on p.id = w.user_id where p.email = 'faris@papay.test'");
  expect(JSON.parse(other.body).length === own[0].n, "admin sees only own transactions");
  const cannotOptIn = await apiAs(admin, "/rest/v1/rpc/set_simulation_consent", { method: "POST", body: JSON.stringify({ p_consent: true }) });
  expect(cannotOptIn.status !== 200, "admin cannot opt into simulations");
  await admin.context().close();
});

await step("admin: dashboard works on mobile without horizontal overflow", async () => {
  const m = await newPage({ width: 360, height: 760 });
  await login(m, "faris@papay.test", "BaruSekali456");
  await m.goto(`${BASE}/pages/settings.html`);
  await m.waitForSelector("#open-admin:not([hidden])");
  await m.click("#open-admin");
  await m.waitForFunction(() => document.querySelectorAll("#admin-users-body tr").length >= 2);
  await m.evaluate(() => document.fonts.ready);
  const overflow = await m.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(overflow <= 0, `admin overflows by ${overflow}px`);
  await shot(m, "32-admin-mobile");
  await m.context().close();
});

// =============================================================== Security Lab
// Separate app on its own origin, admin sign-in verified by Papay through the
// signed gateway, status-only simulations. At this point Faris is an admin and
// Bob has opted in (see the admin journeys above).
let walletBefore;
const BOB_ID = async () => (await pool.query("select id from public.profiles where email = 'bob@papay.test'")).rows[0].id;
const FARIS_ID = async () => (await pool.query("select id from public.profiles where email = 'faris@papay.test'")).rows[0].id;
const waitLabToast = (p, re) => p.waitForFunction((src) => [...document.querySelectorAll("#toasts .toast")].some((t) => new RegExp(src, "i").test(t.textContent)), re.source);
const labApi = (p, method, pathname, body) => p.evaluate(async ({ url, method, body }) => {
  const token = sessionStorage.getItem("papay-lab-session");
  const res = await fetch(url, { method, headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { status: res.status, body: await res.json().catch(() => null) };
}, { url: `http://127.0.0.1:${LAB_PORT}/api/v1${pathname}`, method, body });
async function labSignIn(p, email, password) {
  await p.goto(`${LAB_BASE}/#/login`);
  await p.fill("#email", email);
  await p.fill("#password", password);
  await p.click("#login button[type=submit]");
}
const walletSnapshot = async () => (await pool.query(`select coalesce(sum(w.balance), 0)::text as total,
  (select count(*) from public.transactions)::int as tx from public.wallets w`)).rows[0];

await step("lab: wallet snapshot before any lab activity", async () => {
  walletBefore = await walletSnapshot();
  expect(walletBefore.tx > 0, "there are transactions to protect");
});

await step("lab: Papay links admins to the separate Security Lab app", async () => {
  const p = await newPage({ width: 1366, height: 900 });
  await login(p, "faris@papay.test", "BaruSekali456");
  await p.goto(`${BASE}/pages/admin.html`);
  await p.waitForSelector("#admin-lab-link a");
  expect((await p.getAttribute("#admin-lab-link a", "href")).startsWith(LAB_BASE), "admin link points at the lab app");
  await p.goto(`${BASE}/pages/settings.html`);
  await p.waitForSelector("#open-lab:not([hidden])");
  expect((await p.getAttribute("#open-lab", "href")).startsWith(LAB_BASE), "settings link points at the lab app");
  const old = await p.goto(`${BASE}/pages/lab-overview.html`);
  expect(old.status() === 404, "embedded lab pages are gone from Papay");
  await p.context().close();
});

await step("lab: a normal Papay user cannot sign in to the Security Lab", async () => {
  const p = await newPage({ width: 1366, height: 900 });
  await labSignIn(p, "bob@papay.test", "Rahasia123");
  await p.waitForSelector("#login .form-error:not([hidden])");
  expect(/admins/i.test(await p.locator("#login .form-error").innerText()), "explains admin-only access");
  const r = await labApi(p, "GET", "/stats");
  expect(r.status === 401, `no lab session for users (got ${r.status})`);
  const { rows } = await pool.query(
    "select source, ip from public.security_attempts where action = 'lab.signin_not_admin' and email = 'bob@papay.test'");
  expect(rows.length === 1 && rows[0].source === "lab" && rows[0].ip, `bob's Security Lab sign-in attempt logged: ${JSON.stringify(rows)}`);
  await p.context().close();
});

await step("attempts: forged gateway requests are logged by IP", async () => {
  const url = `http://127.0.0.1:${API_PORT}/functions/v1/security-lab-gateway`;
  for (let i = 0; i < 3; i++) {
    const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json", "User-Agent": "attacker-script/1.0",
      "X-Lab-Timestamp": String(Math.floor(Date.now() / 1000)), "X-Lab-Nonce": "f".repeat(32), "X-Lab-Signature": "0".repeat(64) },
      body: JSON.stringify({ action: "list_targets" }) });
    expect(res.status === 401, `forged request refused (${res.status})`);
  }
  const { rows } = await pool.query("select attempts, user_id, user_agent, ip from public.security_attempts where action = 'gateway.forged_signature'");
  expect(rows.length === 1 && rows[0].attempts === 3 && rows[0].user_id === null && rows[0].user_agent === "attacker-script/1.0" && rows[0].ip,
    `3 forged requests on one row: ${JSON.stringify(rows)}`);
});

await step("lab: admin signs in and sees eligible targets only", async () => {
  lab = await newPage({ width: 1366, height: 900 });
  lab.on("dialog", (d) => d.accept());
  await labSignIn(lab, "faris@papay.test", "BaruSekali456");
  await lab.waitForFunction(() => document.body.dataset.ready === "overview");
  expect((await lab.locator(".who").innerText()).includes("faris@papay.test"), "admin shown");
  expect((await lab.locator(".env-badge").innerText()).toLowerCase().includes("controlled simulation"), "environment labelled");
  await lab.click("a[href='#/new']");
  await lab.waitForSelector("#targets tbody tr");
  const eligible = await lab.locator("#targets tbody").innerText();
  expect(eligible.includes("bob@papay.test") && !eligible.includes("faris@papay.test"), "only opted-in users listed");
  await lab.uncheck("#t-eligible");
  await lab.waitForFunction(() => document.querySelector("#targets tbody")?.textContent.includes("faris@papay.test"));
  const adminRow = lab.locator("#targets tbody tr", { hasText: "faris@papay.test" });
  expect(await adminRow.locator("input[type=radio]").isDisabled(), "admin cannot be selected");
  expect((await adminRow.innerText()).includes("Admin account"), "reason shown");
  await lab.evaluate(() => document.fonts.ready);
  await shot(lab, "40-lab-targets");
});

await step("lab: server rejects ineligible, unknown and multiple targets even if the UI is bypassed", async () => {
  const faris = await FARIS_ID();
  const bob = await BOB_ID();
  const asAdmin = await labApi(lab, "POST", "/simulations", { simulation_type: "phishing", target_user_id: faris });
  expect(asAdmin.status === 409 && asAdmin.body.error.details.reason === "admin_account", "admin target refused");
  const unknown = await labApi(lab, "POST", "/simulations", { simulation_type: "phishing", target_user_id: "99999999-9999-4999-8999-999999999999" });
  expect(unknown.status === 409 && unknown.body.error.details.reason === "not_found", "unknown id refused");
  const many = await labApi(lab, "POST", "/simulations", { simulation_type: "phishing", target_user_id: [bob, faris] });
  expect(many.status === 400, "arrays refused");
  const bulk = await labApi(lab, "POST", "/simulations", { simulation_type: "phishing", target_user_ids: [bob] });
  expect(bulk.status === 400, "bulk field refused");
  const { rows } = await pool.query("select count(*)::int n from public.audit_log where action = 'lab.target_checked' and actor_id = $1", [faris]);
  expect(rows[0].n >= 2, "Papay audited the checks with the admin as actor");
});

let ransomId;
await step("lab: ransomware simulation for Bob runs the full status-only lifecycle", async () => {
  await lab.goto(`${LAB_BASE}/#/new`);
  await lab.waitForSelector("#targets tbody tr");
  await lab.click(".type-card:has(input[value=ransomware])");
  await lab.waitForSelector("#ransom-field:not([hidden])");
  await lab.click("#targets tbody tr:has-text('bob@papay.test') input[type=radio]");
  expect((await lab.locator("#t-selected").innerText()).includes("bob@papay.test"), "selection shown");
  await lab.fill("#note", "E2E class exercise");
  await lab.click("#create-btn");
  await lab.waitForURL(/#\/simulations\/SIM-\d{4}-\d{3}/);
  ransomId = decodeURIComponent(lab.url().split("/").pop());
  await lab.waitForSelector(".stepper");
  expect((await lab.locator(".eyebrow").innerText()).includes("SIMULATION"), "simulation badge");
  expect((await lab.locator("main").innerText()).includes("Rp 50.000"), "default virtual ransom shown");
  for (const [label, status] of [["Start simulation", "Running"], ["Mark detected", "Detected"], ["Contain", "Contained"], ["Resolve", "Resolved"]]) {
    await lab.click(`button[data-to]:has-text("${label}")`);
    await waitLabToast(lab, new RegExp(status));
    await lab.waitForFunction((s) => document.querySelector(".stepper .is-current")?.textContent.includes(s), status);
    if (status === "Running") {
      const items = await lab.locator("table:has-text('Recovered by') tbody tr").allInnerTexts();
      expect(items.length === 5 && items.every((t) => t.includes("Encrypted (simulated)")), "5 synthetic documents marked encrypted (simulated)");
    }
  }
  const items = await lab.locator("table:has-text('Recovered by') tbody tr").allInnerTexts();
  expect(items.every((t) => t.includes("Recovered")), "documents recovered on resolve");
  expect(await lab.locator("button[data-to]").count() === 0, "no actions after resolve");
  const deliveryRows = await lab.locator("table:has-text('Attempts') tbody tr").allInnerTexts();
  expect(deliveryRows.length === 4 && deliveryRows.every((t) => t.includes("Delivered")), `event + 3 status syncs delivered: ${deliveryRows.join(" | ")}`);
  await lab.evaluate(() => document.fonts.ready);
  await shot(lab, "41-lab-simulation-detail");
});

await step("events: the delivered incident reaches only the target's Papay account", async () => {
  const { rows } = await pool.query(`select e.*, p.email from public.security_events e join public.profiles p on p.id = e.user_id where incident_id = $1`, [ransomId]);
  expect(rows.length === 1 && rows[0].email === "bob@papay.test", "stored for bob");
  const e = rows[0];
  expect(e.is_simulation && e.status === "resolved" && e.severity === "high" && e.ransom_amount === 50000, "event fields synced");
  expect(e.affected_items.length === 5 && e.affected_items.every((i) => i.recovered_by === "incident_response"), "items recovered by incident response");
  // The event arrives as "detected", so the later detected-sync is an idempotent no-op.
  expect(e.timeline.length === 3, `timeline: detected, contained, resolved (${e.timeline.length})`);
  const bob = await newPage();
  await login(bob, "bob@papay.test", "Rahasia123");
  const mine = JSON.parse((await apiAs(bob, "/rest/v1/security_events?select=incident_id,user_id", { method: "GET" })).body);
  expect(mine.length === 1 && mine[0].incident_id === ransomId, "bob sees his incident");
  const notif = await pool.query("select count(*)::int n from public.notifications n join public.profiles p on p.id = n.user_id where p.email = 'bob@papay.test' and n.category = 'security' and n.title like 'SIMULASI:%'");
  expect(notif.rows[0].n === 1, "bob got one security notification");
  const forged = await apiAs(bob, "/rest/v1/security_events", { method: "POST", body: JSON.stringify({ incident_id: "SIM-2026-999", user_id: mine[0].user_id, simulation_type: "phishing", title: "Fake alert", message: "Fake alert", severity: "low" }) });
  expect(forged.status === 403, `browser cannot create events (got ${forged.status})`);
  await bob.context().close();
  const admin = await newPage();
  await login(admin, "faris@papay.test", "BaruSekali456");
  const theirs = JSON.parse((await apiAs(admin, "/rest/v1/security_events?select=incident_id", { method: "GET" })).body);
  expect(theirs.length === 0, "admin cannot read bob's incident through the Data API");
  await admin.context().close();
});

const PAID_RANSOM = 25000;
let paidId;
await step("payment: Bob pays a simulated ransom from his virtual Papay wallet, once", async () => {
  const created = await labApi(lab, "POST", "/simulations", { simulation_type: "ransomware", target_user_id: await BOB_ID(), ransom_amount: PAID_RANSOM });
  paidId = created.body.simulation.id;
  const started = await labApi(lab, "POST", `/simulations/${paidId}/transition`, { to: "running" });
  expect(started.body.simulation.delivery_status === "delivered", "delivered on start");

  const balanceOf = async (email) => Number((await pool.query("select w.balance from public.wallets w join public.profiles p on p.id = w.user_id where p.email = $1", [email])).rows[0].balance);
  const before = await balanceOf("bob@papay.test");
  const bob = await newPage();
  await login(bob, "bob@papay.test", "Rahasia123");
  const pay = await apiAs(bob, "/rest/v1/rpc/pay_simulation_ransom", { method: "POST", body: JSON.stringify({ p_incident_id: paidId, p_idempotency_key: `bob-${paidId}-1` }) });
  expect(pay.status === 200, `payment accepted: ${pay.body}`);
  const tx = JSON.parse(pay.body);
  expect(tx.description === "Ransomware Simulation Payment" && tx.status === "completed_simulation" && tx.incident_id === paidId, "ledger entry");
  expect(await balanceOf("bob@papay.test") === before - PAID_RANSOM, "balance debited once");
  const again = JSON.parse((await apiAs(bob, "/rest/v1/rpc/pay_simulation_ransom", { method: "POST", body: JSON.stringify({ p_incident_id: paidId, p_idempotency_key: `bob-${paidId}-2` }) })).body);
  expect(again.duplicate === true && await balanceOf("bob@papay.test") === before - PAID_RANSOM, "second click does not charge again");

  await bob.goto(`${BASE}/pages/history.html`);
  await bob.waitForSelector(".tx-row:has-text('Ransomware Simulation Payment')");
  await bob.click(".tx-row:has-text('Ransomware Simulation Payment')");
  await bob.waitForSelector(".sheet .tx-detail");
  const sheet = await bob.locator(".sheet").innerText();
  expect(sheet.includes("Completed — Simulation") && sheet.includes(paidId), "history shows status and incident ID");
  await bob.evaluate(() => document.fonts.ready);
  await shot(bob, "44-papay-simulation-payment");
  await bob.context().close();

  const faris = await newPage();
  await login(faris, "faris@papay.test", "BaruSekali456");
  const steal = await apiAs(faris, "/rest/v1/rpc/pay_simulation_ransom", { method: "POST", body: JSON.stringify({ p_incident_id: paidId, p_idempotency_key: "faris-steal-1" }) });
  expect(JSON.parse(steal.body)?.error?.code === "forbidden" && steal.body.includes("tidak ditemukan"), "another user cannot pay bob's incident");
  const { rows: stealLog } = await pool.query(
    "select details from public.security_attempts where action = 'ransom.other_user_payment' and email = 'faris@papay.test'");
  expect(stealLog.length === 1 && stealLog[0].details.incident_id === paidId, "the attempt is logged with Faris's account and the incident");
  expect((await pool.query("select count(*)::int n from public.transactions where incident_id = $1", [paidId])).rows[0].n === 1, "no extra payment");
  await faris.context().close();

  // The Lab reads the payment back and marks the five synthetic documents recovered.
  await lab.goto(`${LAB_BASE}/#/simulations/${paidId}`);
  await lab.waitForFunction(() => document.querySelector("main")?.textContent.includes("Paid (virtual)"));
  const items = await lab.locator("table:has-text('Recovered by') tbody tr").allInnerTexts();
  expect(items.length === 5 && items.every((t) => t.includes("Recovered") && t.includes("ransom payment")), "documents recovered by payment");
});

await step("attack log: admin sees the real attacker, the victim sees only a fictional trace", async () => {
  const admin = await newPage({ width: 1366, height: 900 });
  await login(admin, "faris@papay.test", "BaruSekali456");
  await admin.goto(`${BASE}/pages/admin.html`);
  await admin.waitForSelector(`#admin-attacks tr[data-incident="${paidId}"]`);
  const row = (await admin.locator(`#admin-attacks tr[data-incident="${paidId}"]`).innerText()).replace(/\s+/g, " ");
  expect(row.includes("faris@papay.test") && row.includes("bob@papay.test") && row.includes("Dibayar"),
    `attack log row shows attacker, victim and outcome: ${row}`);
  await admin.locator("#admin-attacks").scrollIntoViewIfNeeded();
  await admin.evaluate(() => document.fonts.ready);
  await shot(admin, "34-admin-attack-log");
  await admin.context().close();

  const bob = await newPage();
  await login(bob, "bob@papay.test", "Rahasia123");
  await bob.goto(`${BASE}/pages/security-center.html?incident=${paidId}`);
  await bob.waitForSelector("[data-attacker-trace]");
  const trace = await bob.locator("[data-attacker-trace]").innerText();
  expect(/ATK-[0-9A-F]{4}/.test(trace) && /(192\.0\.2|198\.51\.100|203\.0\.113)\.\d+/.test(trace) && trace.includes("fiktif"), "fictional trace shown");
  expect(!(await bob.locator("main").innerText()).includes("faris@papay.test"), "the real attacker is not shown to the victim");
  const attackerTable = await apiAs(bob, "/rest/v1/security_event_attackers", { method: "GET" });
  expect(attackerTable.status === 403, `victim cannot read attacker identities (${attackerTable.status})`);
  const rows = JSON.parse((await apiAs(bob, `/rest/v1/security_events?select=*&incident_id=eq.${paidId}`, { method: "GET" })).body);
  const farisId = await FARIS_ID();
  expect(rows.length === 1 && !JSON.stringify(rows).includes(farisId), "the real attacker ID is not in the victim's own data");
  await bob.evaluate(() => document.fonts.ready);
  await shot(bob, "55-victim-attacker-trace");
  await bob.context().close();
});

// =============================================================== Homepage pop-up + Security Center
// The mock has no Realtime server, so these journeys exercise the polling
// fallback (SECURITY_ALERTS_REALTIME=false, 2 s interval in env.js above).
const startSim = async (simulation_type, extra = {}) => {
  const created = await labApi(lab, "POST", "/simulations", { simulation_type, target_user_id: await BOB_ID(), ...extra });
  expect(created.status === 201, `create ${simulation_type}: ${JSON.stringify(created.body)}`);
  const started = await labApi(lab, "POST", `/simulations/${created.body.simulation.id}/transition`, { to: "running" });
  expect(started.body.simulation.delivery_status === "delivered", "delivered");
  return created.body.simulation.id;
};
const popupFor = (p, id, timeout = 15000) => p.waitForSelector(`.alert-modal[data-incident="${id}"]`, { timeout });
const eventRow = async (id) => (await pool.query("select * from public.security_events where incident_id = $1", [id])).rows[0];
let popupSecond;

await step("popup: appears automatically without refresh, only for the target user", async () => {
  // Isolate from earlier journeys: everything Bob already has counts as shown.
  await pool.query("update public.security_events set displayed_at = coalesce(displayed_at, now())");
  const bob = await newPage();
  await login(bob, "bob@papay.test", "Rahasia123");
  const faris = await newPage();
  await login(faris, "faris@papay.test", "BaruSekali456");
  const id = await startSim("phishing");
  await popupFor(bob, id);
  const text = await bob.locator(".alert-modal").innerText();
  expect(text.includes("SECURITY ALERT") && text.includes("SIMULASI") && text.includes(id), "alert content");
  expect(text.includes("Sedang") && text.includes("Terdeteksi"), "severity and status");
  // The pop-up saves displayed_at in the background as it opens; give it a moment.
  let shown = null;
  for (let i = 0; i < 20 && !shown; i++) { shown = (await eventRow(id)).displayed_at; if (!shown) await bob.waitForTimeout(250); }
  expect(shown, "display saved in the database");
  await bob.evaluate(() => document.fonts.ready);
  await shot(bob, "50-popup-mobile");
  await faris.waitForTimeout(5000); // more than two polling rounds
  expect(await faris.locator(".alert-modal").count() === 0, "no pop-up for an unrelated user");
  await bob.click(".alert-modal [data-ack]");
  await bob.waitForSelector(".alert-modal", { state: "detached" });
  expect((await eventRow(id)).acknowledged_at, "acknowledgement saved");
  await bob.reload();
  await bob.waitForSelector("body.is-loaded");
  await bob.waitForTimeout(4500);
  expect(await bob.locator(".alert-modal").count() === 0, "acknowledged pop-up does not return after refresh");
  await faris.context().close();
  await bob.context().close();
});

await step("popup: events received while offline show after login, one at a time", async () => {
  const first = await startSim("suspicious_login");
  popupSecond = await startSim("unusual_transaction");
  const bob = await newPage({ width: 1366, height: 900 });
  await login(bob, "bob@papay.test", "Rahasia123");
  await popupFor(bob, first);
  expect(await bob.locator(".alert-modal").count() === 1, "one pop-up at a time");
  await bob.click(".alert-modal [data-ack]");
  await popupFor(bob, popupSecond);
  await bob.evaluate(() => document.fonts.ready);
  await shot(bob, "51-popup-desktop");
  await bob.click(".alert-modal [data-later]");
  await bob.waitForSelector(".alert-modal", { state: "detached" });
  await bob.reload();
  await bob.waitForSelector("body.is-loaded");
  await bob.waitForTimeout(4500);
  expect(await bob.locator(".alert-modal").count() === 0, "each incident is shown only once");
  const second = await eventRow(popupSecond);
  expect(second.displayed_at && !second.acknowledged_at, "closed without acknowledging stays pending");
  await bob.waitForSelector("#sec-dot:not([hidden])");
  expect((await bob.locator("#sec-status").innerText()).includes("belum dikonfirmasi"), "dashboard shows the pending alert");
  await bob.context().close();
});

const lockedFor = (p, id, timeout = 15000) => p.waitForSelector(`.alert-modal.is-locked[data-incident="${id}"]`, { timeout });
const expectLocked = async (p, label) => {
  expect(await p.locator(".alert-modal [data-later]").isHidden(), `${label}: no close button`);
  expect(await p.locator(".alert-modal [data-details]").isHidden(), `${label}: no View Details while locked`);
  expect(await p.locator(".alert-modal [data-pay]").isVisible(), `${label}: Pay Ransom offered`);
  expect((await p.locator(".alert-modal [data-ack]").innerText()).includes("Jangan bayar"), `${label}: "Jangan bayar" offered`);
  expect(await p.locator(".alert-modal [data-logout]").isVisible(), `${label}: Logout stays available`);
  expect((await p.locator(".alert-modal").innerText()).includes("SIMULASI"), `${label}: labelled SIMULASI`);
};

await step("lock: ransomware locks Papay on every page until the admin stops it", async () => {
  const bob = await newPage();
  await login(bob, "bob@papay.test", "Rahasia123");
  const id = await startSim("ransomware", { ransom_amount: 20000 });
  await lockedFor(bob, id);
  await expectLocked(bob, "dashboard");
  const note = await bob.locator(".alert-modal .ransom-note").innerText();
  expect(note.includes("RANSOM NOTE") && (note.match(/Terenkripsi \(simulasi\)/g) || []).length === 5, "ransom note lists five encrypted synthetic documents");
  await bob.keyboard.press("Escape");
  await bob.mouse.click(5, 5); // outside the pop-up
  await bob.waitForTimeout(600);
  expect(await bob.locator(".alert-modal").count() === 1, "Escape and clicking outside do not close it");
  await bob.evaluate(() => document.fonts.ready);
  await shot(bob, "52-lock-mobile");
  // Navigating or refreshing does not escape the lock.
  await bob.goto(`${BASE}/pages/history.html`);
  await lockedFor(bob, id);
  await bob.reload();
  await lockedFor(bob, id);
  // The admin stops the simulation: Papay unlocks by itself, no refresh.
  await labApi(lab, "POST", `/simulations/${id}/transition`, { to: "stopped" });
  await bob.waitForSelector(".alert-modal", { state: "detached", timeout: 15000 });
  await bob.goto(`${BASE}/pages/security-center.html?incident=${id}`);
  await bob.waitForSelector(`.sc-detail[data-incident="${id}"]`);
  const detail = await bob.locator(".sc-detail").innerText();
  for (const part of ["SIMULASI", "Ini simulasi terkendali", "Apa yang terjadi", "Mengapa peringatan ini muncul", "Timeline", "Tindakan pertahanan yang disarankan", "Simulasi sudah selesai"]) {
    expect(detail.includes(part), `detail shows "${part}"`);
  }
  await bob.evaluate(() => document.fonts.ready);
  await shot(bob, "52-security-center-detail");
  await bob.waitForTimeout(3000);
  expect(await bob.locator(".alert-modal").count() === 0, "no lock after the simulation ended");
  await bob.context().close();
});

await step("lock: choosing \"Jangan bayar\" unlocks without paying", async () => {
  const bob = await newPage();
  await login(bob, "bob@papay.test", "Rahasia123");
  const before = await balanceText(bob);
  const id = await startSim("ransomware", { ransom_amount: 15000 });
  await lockedFor(bob, id);
  await bob.click(".alert-modal [data-ack]");
  await bob.waitForSelector(".alert-modal", { state: "detached" });
  const e = await eventRow(id);
  expect(e.acknowledged_at && e.payment_status === "unpaid", "acknowledged, not paid");
  expect((await balanceText(bob)) === before, "balance unchanged");
  await bob.reload();
  await bob.waitForSelector("body.is-loaded");
  await bob.waitForTimeout(4500);
  expect(await bob.locator(".alert-modal").count() === 0, "stays unlocked after refresh");
  await labApi(lab, "POST", `/simulations/${id}/transition`, { to: "stopped" });
  await bob.context().close();
});

const POPUP_RANSOM = 10000;
await step("popup: Pay Ransom pays from the virtual wallet and updates the balance at once", async () => {
  const bob = await newPage({ width: 1366, height: 900 });
  await login(bob, "bob@papay.test", "Rahasia123");
  const before = await balanceText(bob);
  const id = await startSim("ransomware", { ransom_amount: POPUP_RANSOM });
  await lockedFor(bob, id);
  await expectLocked(bob, "before paying");
  await bob.click(".alert-modal [data-pay]");
  await bob.click(".alert-modal [data-confirm-pay]");
  await bob.waitForSelector(".alert-modal .ransom-paid");
  expect((await bob.locator(".alert-modal .ransom-paid").innerText()).includes("Paid"), "payment status Paid");
  expect(await bob.locator(".alert-modal .doc-state--ok").count() === 5 && await bob.locator(".alert-modal .doc-state--locked").count() === 0,
    "five documents recovered");
  const after = await balanceText(bob);
  const n = (t) => Number(t.replace(/[^\d]/g, ""));
  expect(n(before) - n(after) === POPUP_RANSOM, `balance updated without reload: ${before} -> ${after}`);
  await bob.evaluate(() => document.fonts.ready);
  await shot(bob, "53-popup-paid");
  const e = await eventRow(id);
  expect(e.payment_status === "paid" && e.affected_items.every((i) => i.status === "recovered"), "incident paid in Supabase");
  const tx = (await pool.query("select * from public.transactions where incident_id = $1", [id])).rows;
  expect(tx.length === 1 && tx[0].description === "Ransomware Simulation Payment" && tx[0].status === "completed_simulation", "one ledger entry");
  // Paying answers the note: the pop-up unlocks and offers the normal actions.
  expect(await bob.locator(".alert-modal.is-locked").count() === 0, "unlocked after paying");
  expect((await bob.locator(".alert-modal [data-ack]").innerText()).includes("Acknowledge"), "normal Acknowledge after paying");
  await bob.click(".alert-modal [data-ack]");
  await bob.waitForSelector(".alert-modal", { state: "detached" });
  await bob.context().close();
});

await step("security center: own events only, acknowledgement persists, works on mobile", async () => {
  const bob = await newPage({ width: 360, height: 760 });
  await login(bob, "bob@papay.test", "Rahasia123");
  await bob.goto(`${BASE}/pages/security-center.html`);
  await bob.waitForSelector(".sc-list .sc-item");
  const { rows } = await pool.query("select incident_id from public.security_events e join public.profiles p on p.id = e.user_id where p.email = 'bob@papay.test'");
  expect(await bob.locator(".sc-list .sc-item").count() === rows.length, "lists all of bob's incidents");
  const list = await bob.locator(".sc-list").innerText();
  expect(rows.every((r) => list.includes(r.incident_id)), "every incident ID listed");
  expect(list.includes("Belum dikonfirmasi") && list.includes("Dikonfirmasi"), "acknowledgement state shown");
  const overflow = await bob.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(overflow <= 0, `security center overflows by ${overflow}px`);
  await bob.evaluate(() => document.fonts.ready);
  await shot(bob, "54-security-center-mobile");
  await bob.goto(`${BASE}/pages/security-center.html?incident=${popupSecond}`);
  await bob.click(".sc-detail [data-ack]");
  await bob.waitForSelector(".sc-detail .chip-state--ok");
  await bob.reload();
  await bob.waitForSelector(".sc-detail .chip-state--ok");
  expect((await eventRow(popupSecond)).acknowledged_at, "acknowledged from the Security Center");
  await bob.goto(`${BASE}/pages/dashboard.html`);
  await bob.waitForSelector("body.is-loaded");
  const pending = (await pool.query("select count(*)::int n from public.security_events e join public.profiles p on p.id = e.user_id where p.email = 'bob@papay.test' and acknowledged_at is null")).rows[0].n;
  await bob.waitForFunction((n) => document.querySelector("#sec-status")?.textContent.includes(n ? `${n} peringatan simulasi belum dikonfirmasi` : "Tidak ada peringatan aktif"), pending);
  await bob.context().close();

  const faris = await newPage();
  await login(faris, "faris@papay.test", "BaruSekali456");
  await faris.goto(`${BASE}/pages/security-center.html`);
  await faris.waitForSelector("#sc-root .empty-state");
  await faris.goto(`${BASE}/pages/security-center.html?incident=${popupSecond}`);
  await faris.waitForFunction(() => document.querySelector("#sc-root")?.textContent.includes("tidak ditemukan"));
  await faris.context().close();
});

await step("lab: consent revoked in Papay blocks the next start immediately", async () => {
  const create = await labApi(lab, "POST", "/simulations", { simulation_type: "phishing", target_user_id: await BOB_ID() });
  expect(create.status === 201, "created while Bob consents");
  const simId = create.body.simulation.id;
  // Bob opts out through Papay's own settings UI.
  const bob = await newPage();
  await login(bob, "bob@papay.test", "Rahasia123");
  await bob.goto(`${BASE}/pages/settings.html`);
  await bob.waitForFunction(() => document.querySelector("#settings-name")?.textContent !== "-");
  await bob.click("#open-simulation");
  await bob.waitForSelector("[data-consent]:checked");
  await bob.click("[data-consent]");
  await waitToastMain(bob, /keluar dari simulasi/);
  await bob.context().close();
  await lab.goto(`${LAB_BASE}/#/simulations/${simId}`);
  await lab.click('button[data-to="running"]');
  await waitLabToast(lab, /not opted into/);
  expect((await labApi(lab, "GET", `/simulations/${simId}`)).body.simulation.status === "created", "still created");
  await lab.click('button[data-to="stopped"]');
  await waitLabToast(lab, /Stopped/);
  // Bob is no longer offered as a target.
  const targets = await labApi(lab, "GET", "/targets?eligible=1");
  expect(!targets.body.users.some((u) => u.email === "bob@papay.test"), "bob not eligible any more");
});

await step("lab: incidents, monitoring and reports", async () => {
  await lab.goto(`${LAB_BASE}/#/incidents`);
  await lab.waitForFunction((id) => document.querySelector("main")?.textContent.includes(id), ransomId);
  await lab.goto(`${LAB_BASE}/#/monitoring`);
  await lab.waitForSelector(".feed-item");
  expect((await lab.locator(".feed").innerText()).includes("signed in to the Security Lab"), "activity log shows sign-in");
  await lab.goto(`${LAB_BASE}/#/overview`);
  await lab.waitForSelector(".kpi strong");
  const stats = (await labApi(lab, "GET", "/stats")).body;
  expect((await lab.locator(".kpis").innerText()).includes(`Total simulations\n${stats.total_simulations}`), "overview counts match the API");
  await lab.goto(`${LAB_BASE}/#/reports`);
  await lab.waitForSelector("table.table--report tbody tr");
  const [download] = await Promise.all([lab.waitForEvent("download"), lab.click("[data-dl=csv]")]);
  const csv = fs.readFileSync(await download.path(), "utf8");
  expect(csv.startsWith("simulation_id,"), `CSV header: ${csv.slice(0, 60)}`);
  expect(csv.includes(ransomId) && csv.includes("bob@papay.test"), `CSV lists ${ransomId} for bob`);
  expect(csv.includes(",resolved,"), "CSV has the final status");
  await lab.evaluate(() => document.fonts.ready);
  await shot(lab, "42-lab-reports");
});

await step("lab: mobile layout without horizontal overflow", async () => {
  const m = await newPage({ width: 360, height: 760 });
  await labSignIn(m, "faris@papay.test", "BaruSekali456");
  await m.waitForFunction(() => document.body.dataset.ready === "overview");
  for (const route of ["overview", "simulations", "new", "incidents", "monitoring", "reports", `simulations/${ransomId}`]) {
    await m.goto(`${LAB_BASE}/#/${route}`);
    await m.waitForFunction(() => document.body.dataset.ready && !document.querySelector(".skeleton"));
    await m.waitForLoadState("networkidle");
    const overflow = await m.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow <= 0, `${route} overflows by ${overflow}px`);
  }
  await m.goto(`${LAB_BASE}/#/simulations/${ransomId}`);
  await m.waitForSelector(".stepper");
  await m.evaluate(() => document.fonts.ready);
  await shot(m, "43-lab-mobile");
  await m.context().close();
});

await step("lab: sign out ends the lab session", async () => {
  const before = await lab.evaluate(() => sessionStorage.getItem("papay-lab-session"));
  await lab.click("[data-signout]");
  await lab.waitForSelector("#login");
  const r = await fetch(`http://127.0.0.1:${LAB_PORT}/api/v1/me`, { headers: { Authorization: `Bearer ${before}`, Origin: LAB_BASE } });
  expect(r.status === 401, "old token rejected");
  await lab.context().close();
});

await step("lab: the only wallet changes are the virtual ransom payments the user chose to make", async () => {
  const after = await walletSnapshot();
  expect(Number(after.total) === Number(walletBefore.total) - PAID_RANSOM - POPUP_RANSOM && after.tx === walletBefore.tx + 2,
    `wallets changed unexpectedly: ${JSON.stringify(walletBefore)} -> ${JSON.stringify(after)}`);
  const { rows } = await pool.query("select status, incident_id from public.transactions order by created_at desc limit 2");
  expect(rows.every((r) => r.incident_id && r.status === "completed_simulation"), "the newest transactions are the two simulation payments");
  const files = fs.readdirSync(labDir, { recursive: true }).map(String).filter((f) => !fs.statSync(path.join(labDir, f)).isDirectory());
  expect(files.every((f) => path.basename(f).startsWith("simulations.sqlite3")), `lab wrote only its database: ${files.join(", ")}`);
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
// On Windows the killed lab process may still hold lab.sqlite3 for a moment.
try { fs.rmSync(labDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); }
catch (err) { console.log(`note: could not remove ${labDir}: ${err.code}`); }
api.close();
web.close();
labWeb.close();
await pool.end();
console.log(results.join("\n"));
console.log(`\n${results.length - failures}/${results.length} passed. Screenshots: tests/screenshots/`);
if (consoleErrors.length) console.log("console:", consoleErrors.slice(0, 10));
if (failures && labLog) console.log("lab service log (tail):\n" + labLog.split("\n").slice(-15).join("\n"));
process.exit(failures ? 1 : 0);
