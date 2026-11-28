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
import { execFileSync } from "node:child_process";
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
    return res.end(`export default { SUPABASE_URL: "http://localhost:${API_PORT}", SUPABASE_ANON_KEY: "${ANON_KEY}", USE_EDGE_FUNCTIONS: false };`);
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
async function step(name, fn) {
  try {
    await fn();
    results.push(`PASS  ${name}`);
  } catch (err) {
    failures++;
    await page?.screenshot({ path: path.join(SHOTS, `FAIL-${name.replace(/[^a-z0-9]+/gi, "-").slice(0, 40)}.png`) }).catch(() => {});
    results.push(`FAIL  ${name}\n      ${String(err.message).split("\n")[0]}`);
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
api.close();
web.close();
await pool.end();
console.log(results.join("\n"));
console.log(`\n${results.length - failures}/${results.length} passed. Screenshots: tests/screenshots/`);
if (consoleErrors.length) console.log("console:", consoleErrors.slice(0, 10));
process.exit(failures ? 1 : 0);
