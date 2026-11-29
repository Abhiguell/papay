// Papay Security Lab - shared client for the local lab service.
//
// Talks ONLY to the loopback lab service (config.labApiUrl). It never imports
// wallet.js and never calls Supabase RPCs, so lab activity can't touch real
// balances or transactions.
import { config } from "../supabase.js";
import { $, $$, icon, toast, escapeHtml, openSheet, setBusy, hydrateIcons, LAB_NAV, formatIDR } from "../ui.js";

const TOKEN_KEY = "papay.lab.token";
const BASE = `${config.labApiUrl}/api/v1`;

export class LabApiError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

const readToken = () => { try { return sessionStorage.getItem(TOKEN_KEY); } catch { return null; } };
const writeToken = (t) => { try { t ? sessionStorage.setItem(TOKEN_KEY, t) : sessionStorage.removeItem(TOKEN_KEY); } catch { /* private mode */ } };

async function request(path, { method = "GET", body, raw = false } = {}) {
  const headers = {};
  const token = readToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let res;
  try {
    res = await fetch(BASE + path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined, credentials: "omit", cache: "no-store" });
  } catch {
    throw new LabApiError(0, "offline", "The Security Lab service is not running on this computer.");
  }
  if (raw && res.ok) return res;
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON */ }
  if (!res.ok) {
    const err = data?.error || {};
    if (res.status === 401) writeToken(null);
    throw new LabApiError(res.status, err.code || "error", err.message || `Request failed (${res.status}).`, err.details);
  }
  return data;
}

export const lab = {
  get: (p) => request(p),
  post: (p, body = {}) => request(p, { method: "POST", body }),
  del: (p) => request(p, { method: "DELETE" }),
  async download(path, fallbackName) {
    const res = await request(path, { raw: true });
    const blob = await res.blob();
    const cd = res.headers.get("Content-Disposition") || "";
    const name = /filename="([^"]+)"/.exec(cd)?.[1] || fallbackName;
    const url = URL.createObjectURL(blob);
    const a = Object.assign(document.createElement("a"), { href: url, download: name });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  async pair(code) {
    const data = await request("/pair", { method: "POST", body: { code } });
    writeToken(data.token);
    return data;
  },
  async unpair() {
    try { await request("/unpair", { method: "POST", body: {} }); } catch { /* already gone */ }
    writeToken(null);
  },
  hasToken: () => Boolean(readToken()),
};

// ---------------------------------------------------------------------------
// Formatting & small components
// ---------------------------------------------------------------------------
const num = new Intl.NumberFormat("en-US");
const dt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
export const fmtNum = (n) => num.format(Number(n || 0));
export const fmtTime = (iso) => (iso ? dt.format(new Date(iso)) : "-");
export const fmtPct = (r) => (r === null || r === undefined ? "-" : `${Math.round(r * 1000) / 10}%`);
export const shortHash = (h) => (h ? `${h.slice(0, 10)}…${h.slice(-6)}` : "-");
/** Ransom amounts: Rupiah when paid with the real Papay balance, LAB credits otherwise. */
export const fmtRansom = (n) => (config.labRealPayment ? formatIDR(n) : `${fmtNum(n)} LAB`);

const STATUS = {
  // tone, icon, label
  clean: ["good", "circle-check", "Clean"],
  discovered: ["info", "file-search", "Discovered"],
  analyzed: ["info", "file-search", "Analyzed"],
  locked: ["critical", "file-lock", "Locked (simulated)"],
  restored: ["good", "circle-check", "Restored"],
  unrecoverable: ["critical", "circle-x", "Unrecoverable"],
  match: ["good", "circle-check", "Match"],
  mismatch: ["critical", "circle-x", "Mismatch"],
  missing: ["serious", "triangle-alert", "Missing"],
  open: ["critical", "shield-alert", "Open"],
  contained: ["warning", "triangle-alert", "Contained"],
  resolved: ["good", "circle-check", "Resolved"],
  pending: ["warning", "clock", "Pending"],
  confirmed: ["good", "circle-check", "Confirmed"],
  failed: ["critical", "circle-x", "Failed"],
  verified: ["good", "shield-check", "Verified"],
  corrupted: ["critical", "circle-x", "Corrupted"],
  unverified: ["neutral", "clock", "Unverified"],
  no_backup: ["critical", "circle-x", "No backup"],
  backup_invalid: ["critical", "circle-x", "Backup invalid"],
  paid: ["critical", "banknote", "Paid"],
  declined: ["good", "shield-check", "Not paid"],
  decryptor_works: ["warning", "circle-check", "Decryptor worked"],
  partial: ["serious", "triangle-alert", "Partial decryption"],
  no_response: ["critical", "circle-x", "No response"],
  re_extortion: ["critical", "shield-alert", "Re-extortion"],
  decryptor_failed: ["critical", "circle-x", "Decryptor failed"],
  info: ["info", "info", "Info"],
  low: ["neutral", "info", "Low"],
  medium: ["warning", "triangle-alert", "Medium"],
  high: ["serious", "triangle-alert", "High"],
  critical: ["critical", "shield-alert", "Critical"],
};
export function status(key, label) {
  const [tone, ic, text] = STATUS[key] || ["neutral", "info", key];
  return `<span class="status status--${tone}">${icon(ic, 13)}${escapeHtml(label || text)}</span>`;
}

export const STATE_LABEL = {
  created: "Created", generated: "Documents generated", accessed: "Attacker inside", discovered: "Discovery done", analyzed: "Analysis done",
  impacted: "Simulated attack done", detected: "Detected", notified: "Incident open", recovered: "Recovered",
};

export function tile(label, value, iconName, note = "") {
  return `<div class="tile"><p class="tile-label">${icon(iconName, 16)}${escapeHtml(label)}</p>
    <p class="tile-value">${value}</p>${note ? `<p class="tile-note">${escapeHtml(note)}</p>` : ""}</div>`;
}

export function emptyPanel(iconName, title, text, action = "") {
  return `<div class="empty-state"><span class="empty-icon">${icon(iconName, 26)}</span>
    <p class="empty-title">${escapeHtml(title)}</p><p class="empty-text">${escapeHtml(text)}</p>${action}</div>`;
}

export function feedItem(e, { showSession = false } = {}) {
  return `<div class="feed-item">
    <span class="feed-dot feed-dot--${escapeHtml(e.severity)}" aria-hidden="true"></span>
    <div><p class="feed-msg">${escapeHtml(e.message)}</p>
      <p class="feed-meta"><span>${fmtTime(e.created_at)}</span><span>${escapeHtml(e.stage)}</span>${status(e.severity)}${showSession && e.session_name ? `<span>${escapeHtml(e.session_name)}</span>` : ""}</p>
    </div></div>`;
}

// ---------------------------------------------------------------------------
// Lifecycle stepper
// ---------------------------------------------------------------------------
export const STEP_ORDER = ["generate", "access", "discover", "analyze", "impact", "detect", "notify", "recover"];
export const STEP_LABEL = {
  generate: "Generate", access: "Initial access", discover: "Discovery", analyze: "Analysis", impact: "Simulated encryption",
  detect: "Detection", notify: "Notification", recover: "Recovery",
};
const STATE_INDEX = { created: 0, generated: 1, accessed: 2, discovered: 3, analyzed: 4, impacted: 5, detected: 6, notified: 7, recovered: 8 };

export function stepper(session) {
  const done = STATE_INDEX[session.state] ?? 0;
  return `<ol class="stepper" aria-label="Simulation lifecycle">${STEP_ORDER.map((s, i) => {
    const cls = i < done ? "is-done" : i === done ? "is-next" : "";
    const state = i < done ? `${icon("check", 12)} Done` : i === done ? `${icon("play", 12)} Next` : "Waiting";
    return `<li class="step ${cls}"><span class="step-index">Step ${i + 1}</span><span class="step-label">${STEP_LABEL[s]}</span><span class="step-state">${state}</span></li>`;
  }).join("")}</ol>`;
}

export async function runStep(session, step, button) {
  setBusy(button, true, "Running...");
  try {
    const res = await lab.post(`/sessions/${session.id}/steps/${step}`);
    toast(step === "backup" ? "Backup created" : `${STEP_LABEL[step]} completed`, "success", 2200);
    return res;
  } catch (err) {
    toast(err.message, "error");
    throw err;
  } finally {
    setBusy(button, false);
  }
}

// ---------------------------------------------------------------------------
// Session picker (shared by Monitoring, Incidents, Recovery, Reports)
// ---------------------------------------------------------------------------
const SESSION_KEY = "papay.lab.session";
export async function sessionPicker(container, onChange) {
  const { sessions } = await lab.get("/sessions");
  if (!sessions.length) {
    container.innerHTML = emptyPanel("flask-conical", "No simulation sessions yet",
      "Create a session on the Overview page to start the lifecycle.",
      `<a class="btn btn-primary btn-sm" href="lab-overview.html" style="margin-top:12px">Go to Overview</a>`);
    return null;
  }
  const fromUrl = new URLSearchParams(location.search).get("session");
  let saved = null;
  try { saved = sessionStorage.getItem(SESSION_KEY); } catch { /* ignore */ }
  const pick = [fromUrl, saved].find((id) => sessions.some((s) => s.id === id)) || sessions[0].id;
  container.innerHTML = `<div class="session-bar">
    <label for="lab-session" class="sr-only">Simulation session</label>
    <div class="input-wrap">${icon("flask-conical", 18)}<select id="lab-session">${sessions.map((s) =>
      `<option value="${s.id}" ${s.id === pick ? "selected" : ""}>${escapeHtml(s.name)} · ${escapeHtml(STATE_LABEL[s.state] || s.state)}</option>`).join("")}</select></div>
    <button type="button" class="btn btn-ghost btn-sm" data-refresh>${icon("refresh-cw", 16)} Refresh</button>
  </div>`;
  const select = $("#lab-session", container);
  const emit = () => {
    try { sessionStorage.setItem(SESSION_KEY, select.value); } catch { /* ignore */ }
    const url = new URL(location.href);
    url.searchParams.set("session", select.value);
    history.replaceState(null, "", url);
    onChange(sessions.find((s) => s.id === select.value) || { id: select.value });
  };
  select.addEventListener("change", emit);
  $("[data-refresh]", container).addEventListener("click", emit);
  emit();
  return select.value;
}

// ---------------------------------------------------------------------------
// Page shell: tabs, connection chip, pairing / offline states
// ---------------------------------------------------------------------------
function renderTabs(active) {
  const nav = $("#lab-tabs");
  if (!nav) return;
  nav.innerHTML = LAB_NAV.map((n) => `<a class="lab-tab ${n.id === active ? "is-active" : ""}" href="${n.href}" ${n.id === active ? 'aria-current="page"' : ""}>${icon(n.icon, 16)}${n.label}</a>`).join("");
}

function renderStatus(state) {
  const el = $("#lab-status");
  if (!el) return;
  const map = { online: ["is-online", "Lab service connected"], offline: ["is-offline", "Lab service offline"], pairing: ["", "Not paired"] };
  const [cls, label] = map[state];
  el.innerHTML = `<span class="conn ${cls}" role="status"><span class="conn-dot"></span><span class="conn-label">${label}</span></span>
    ${state === "online" ? `<button type="button" class="icon-btn" data-unpair aria-label="Disconnect from lab service" title="Disconnect">${icon("log-out", 18)}</button>` : ""}`;
  $("[data-unpair]", el)?.addEventListener("click", async () => {
    await lab.unpair();
    location.reload();
  });
}

function offlinePanel(root, retry) {
  root.innerHTML = `<section class="panel connect">
    <h2>Start the Security Lab service</h2>
    <p>The lab runs as a separate local service so it stays isolated from Papay's wallet and database. Start it in a terminal from the <code>papay</code> folder:</p>
    <pre>cd lab-service
python -m venv .venv
.venv/Scripts/activate      # Windows (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt
python run_lab.py</pre>
    <p>It listens on <code>${escapeHtml(config.labApiUrl)}</code> only and prints a pairing code.</p>
    <div class="panel-actions" style="margin-top:14px"><button type="button" class="btn btn-primary btn-sm" data-retry>${icon("refresh-cw", 16)} Try again</button></div>
  </section>`;
  $("[data-retry]", root).addEventListener("click", retry);
}

function pairingPanel(root, onPaired) {
  root.innerHTML = `<section class="panel connect">
    <h2>Pair this browser with the lab service</h2>
    <p>Enter the 8-character pairing code shown in the terminal where <code>run_lab.py</code> is running. The connection lasts for this browser tab.</p>
    <form id="pair-form" novalidate>
      <div class="field"><label for="pair-code" class="sr-only">Pairing code</label>
        <div class="input-wrap">${icon("link", 18)}<input id="pair-code" maxlength="32" autocomplete="off" spellcheck="false" placeholder="ABCD2345"></div></div>
      <button type="submit" class="btn btn-primary">Connect</button>
    </form>
  </section>`;
  const form = $("#pair-form", root);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("button[type=submit]", form);
    setBusy(btn, true, "Connecting...");
    try {
      await lab.pair($("#pair-code", form).value);
      toast("Connected to the Security Lab", "success", 2000);
      onPaired();
    } catch (err) {
      setBusy(btn, false);
      toast(err.message, "error");
    }
  });
  setTimeout(() => $("#pair-code", root)?.focus(), 50);
}

/**
 * Bootstraps a lab page: tabs, connection check, pairing, then render(root).
 * render may throw LabApiError(401) to re-trigger pairing.
 */
export async function initLabPage(active, render) {
  renderTabs(active);
  hydrateIcons();
  const root = $("#lab-root");
  const start = async () => {
    try {
      await lab.get("/health");
    } catch {
      renderStatus("offline");
      return offlinePanel(root, start);
    }
    if (!lab.hasToken()) {
      renderStatus("pairing");
      return pairingPanel(root, start);
    }
    renderStatus("online");
    try {
      await render(root);
      hydrateIcons(root);
    } catch (err) {
      if (err instanceof LabApiError && err.status === 401) {
        renderStatus("pairing");
        return pairingPanel(root, start);
      }
      if (err instanceof LabApiError && err.status === 0) {
        renderStatus("offline");
        return offlinePanel(root, start);
      }
      console.error(err);
      toast(err.message || "Something went wrong.", "error");
    }
  };
  await start();
}

export function confirmAction({ title, text, confirmText, danger = false }) {
  return new Promise((resolve) => {
    let decided = false;
    const sheet = openSheet({
      title,
      body: `<div class="stack"><p class="muted">${escapeHtml(text)}</p>
        <button type="button" class="btn ${danger ? "btn-danger-soft" : "btn-primary"} btn-block" data-yes>${escapeHtml(confirmText)}</button></div>`,
      onClose: () => !decided && resolve(false),
    });
    $("[data-yes]", sheet.body).addEventListener("click", () => { decided = true; sheet.close(); resolve(true); });
  });
}

export { $, $$, icon, toast, escapeHtml, openSheet, setBusy };
