// Papay Security Lab: separate admin frontend (hash-routed single page).
// Every value rendered from the API goes through esc(); no innerHTML with raw data.
import { icon } from "./icons.js";
import { ApiError, config, lab, setUnauthorizedHandler } from "./api.js";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const dateFmt = new Intl.DateTimeFormat("en-GB", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
const when = (iso) => (iso ? dateFmt.format(new Date(iso)) : "–");
const rupiah = (n) => `Rp ${new Intl.NumberFormat("id-ID").format(Number(n || 0))}`;

const STATUS = {
  created: ["Created", "neutral", "circle-check"],
  running: ["Running", "info", "play"],
  detected: ["Detected", "critical", "triangle-alert"],
  contained: ["Contained", "warning", "shield-alert"],
  resolved: ["Resolved", "good", "shield-check"],
  stopped: ["Stopped", "neutral", "circle-x"],
};
const SEVERITY = { low: "good", medium: "warning", high: "serious", critical: "critical" };
const ACTION = {
  running: ["Start simulation", "play", "primary"],
  detected: ["Mark detected", "triangle-alert", "outline"],
  contained: ["Contain", "shield-alert", "outline"],
  resolved: ["Resolve", "shield-check", "outline"],
  stopped: ["Stop", "circle-x", "danger"],
};
const REASON = {
  admin_account: "Admin account",
  account_inactive: "Not active",
  no_consent: "No consent",
  not_found: "Not found",
};
const ITEM_STATUS = { unaffected: ["Unaffected", "neutral"], encrypted_simulated: ["Encrypted (simulated)", "critical"], recovered: ["Recovered", "good"] };
const DELIVERY = { not_sent: ["Not sent", "neutral"], pending: ["Pending", "warning"], delivered: ["Delivered", "good"], failed: ["Failed", "critical"], rejected: ["Rejected", "critical"] };
const PAYMENT = { unpaid: ["Unpaid", "warning"], paid: ["Paid (virtual)", "info"] };
const KIND = (k) => (k === "create" ? "Security event" : `Status: ${cap(k.slice(7))}`);

const statusPill = (s) => { const [l, t, i] = STATUS[s] || [s, "neutral", "info"]; return `<span class="pill pill--${t}">${icon(i, 14)}${esc(l)}</span>`; };
const cap = (s) => String(s ?? "").charAt(0).toUpperCase() + String(s ?? "").slice(1);
const severityPill = (s) => `<span class="pill pill--${SEVERITY[s] || "neutral"}"><span class="dot"></span>${esc(cap(s))}</span>`;
const simBadge = () => `<span class="sim-badge">${icon("flask-conical", 13)}SIMULATION</span>`;
const pill = ([label, tone]) => `<span class="pill pill--${tone}">${esc(label)}</span>`;

function toast(message, type = "info") {
  const host = $("#toasts");
  while (host.children.length >= 3) host.firstElementChild.remove();
  const el = document.createElement("div");
  el.className = `toast toast--${type}`;
  el.innerHTML = `${icon(type === "error" ? "circle-alert" : type === "success" ? "circle-check" : "info", 18)}<span></span>`;
  el.querySelector("span").textContent = message;
  host.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

const errorBox = (err) => `<div class="empty empty--error">${icon("circle-alert", 22)}<p>${esc(err.message || err)}</p></div>`;
const empty = (ic, title, text) => `<div class="empty">${icon(ic, 26)}<strong>${esc(title)}</strong><p>${esc(text)}</p></div>`;

// ----------------------------------------------------------------- shell
const NAV = [
  ["overview", "Overview", "layout-dashboard"],
  ["simulations", "Simulations", "flask-conical"],
  ["incidents", "Incidents", "shield-alert"],
  ["monitoring", "Monitoring", "activity"],
  ["reports", "Reports", "chart-column"],
];
let admin = null;
// Incremented on every route change; a view that awaited data checks it so a
// slow response never renders into (or wires up) a page the user already left.
let navSeq = 0;
const live = (t) => t === navSeq;

function shell(active) {
  const app = $("#app");
  if (!$(".layout", app)) {
    app.className = "";
    app.removeAttribute("aria-busy");
    app.innerHTML = `<div class="layout">
      <aside class="side">
        <a class="brand" href="#/overview">${icon("shield-check", 24)}<span>Papay<small>Security Lab</small></span></a>
        <nav class="nav" aria-label="Security Lab"></nav>
        <div class="side-foot">
          <a class="nav-link" href="${esc(config.papayUrl)}/pages/admin.html">${icon("chevron-left", 18)}<span>Back to Papay</span></a>
          <button type="button" class="nav-link" data-signout>${icon("log-out", 18)}<span>Sign out</span></button>
        </div>
      </aside>
      <div class="main">
        <header class="topbar">
          <span class="env-badge">${icon("flask-conical", 14)}Controlled simulation environment</span>
          <span class="who">${icon("user", 16)}<span data-admin></span></span>
        </header>
        <main id="view" tabindex="-1"></main>
      </div>
    </div>`;
    $("[data-signout]", app).addEventListener("click", async () => { await lab.signOut(); admin = null; location.hash = "#/login"; });
  }
  $(".nav", app).innerHTML = NAV.map(([id, label, ic]) =>
    `<a class="nav-link ${id === active ? "is-active" : ""}" href="#/${id}" ${id === active ? 'aria-current="page"' : ""}>${icon(ic, 18)}<span>${label}</span></a>`).join("");
  $("[data-admin]", app).textContent = admin?.email || "";
  return $("#view");
}

function head(view, title, sub, actions = "") {
  view.innerHTML = `<div class="page-head"><div><h1>${esc(title)}</h1><p class="muted">${esc(sub)}</p></div><div class="head-actions">${actions}</div></div><div class="page-body"></div>`;
  return $(".page-body", view);
}

// ----------------------------------------------------------------- login
function loginView() {
  const app = $("#app");
  app.className = "login-wrap";
  app.removeAttribute("aria-busy");
  app.innerHTML = `<main class="login-card">
    <div class="login-brand">${icon("shield-check", 34)}<div><h1>Papay Security Lab</h1><p class="muted">Controlled, status-only security simulations</p></div></div>
    ${config.ready ? "" : `<div class="notice notice--warn">${icon("triangle-alert", 18)}<span>Not configured: copy <code>security-lab/config.example.js</code> to <code>config.js</code>.</span></div>`}
    <form id="login" class="form" novalidate>
      <label class="field"><span>Papay admin email</span><input id="email" type="email" autocomplete="username" required maxlength="255"></label>
      <label class="field"><span>Password</span><input id="password" type="password" autocomplete="current-password" required maxlength="128"></label>
      <p class="form-error" hidden></p>
      <button class="btn btn--primary btn--block" type="submit">${icon("lock", 16)}Sign in</button>
    </form>
    <p class="fine">${icon("info", 14)}Admin accounts only. Your role is verified by Papay on the server. Simulations never touch real files, devices or money.</p>
  </main>`;
  const form = $("#login");
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("button", form);
    const err = $(".form-error", form);
    err.hidden = true;
    btn.disabled = true;
    try {
      admin = await lab.signIn($("#email").value.trim(), $("#password").value);
      location.hash = "#/overview";
    } catch (ex) {
      err.textContent = ex.message;
      err.hidden = false;
    } finally {
      btn.disabled = false;
    }
  });
  $("#email").focus();
}

// ----------------------------------------------------------------- overview
async function overviewView() {
  const t0 = navSeq;
  const view = shell("overview");
  const body = head(view, "Overview", "Simulation activity across the Papay ecosystem.",
    `<a class="btn btn--primary" href="#/new">${icon("plus", 16)}New simulation</a>`);
  body.innerHTML = `<div class="kpis">${"<div class='kpi skeleton'></div>".repeat(5)}</div>`;
  try {
    const s = await lab.stats();
    if (!live(t0)) return;
    const kpis = [
      ["Total simulations", s.total_simulations, "flask-conical", ""],
      ["Active", s.active_simulations, "play", "info"],
      ["Detected", s.detected_simulations, "triangle-alert", "critical"],
      ["Resolved", s.resolved_simulations, "shield-check", "good"],
      ["Incidents", s.total_incidents, "shield-alert", "warning"],
    ];
    const max = Math.max(1, ...Object.values(s.by_status));
    body.innerHTML = `
      <div class="kpis">${kpis.map(([l, v, ic, tone]) => `<div class="kpi kpi--${tone}"><span class="kpi-icon">${icon(ic, 18)}</span><small>${l}</small><strong>${esc(v)}</strong></div>`).join("")}</div>
      <div class="grid-2">
        <section class="panel"><h2>Status distribution</h2>
          <ul class="bars">${Object.entries(s.by_status).map(([k, v]) => `<li><span class="bar-label">${statusPill(k)}</span>
            <span class="bar-track" role="img" aria-label="${esc(STATUS[k][0])}: ${v}"><span class="bar-fill bar-fill--${STATUS[k][1]}" data-w="${Math.round((v / max) * 100)}"></span></span><span class="bar-value">${v}</span></li>`).join("")}</ul>
        </section>
        <section class="panel"><h2>Recent activity</h2>${activityList(s.recent_activity)}</section>
      </div>`;
    // CSP forbids inline style attributes; CSSOM from script is allowed.
    $$(".bar-fill", body).forEach((el) => el.style.setProperty("width", `${el.dataset.w}%`));
  } catch (err) { if (live(t0)) body.innerHTML = errorBox(err); }
}

function activityList(rows) {
  if (!rows.length) return empty("activity", "No activity yet", "Create a simulation to get started.");
  return `<ol class="feed">${rows.map((a) => `<li class="feed-item feed-item--${esc(a.severity)}">
    <span class="feed-dot" aria-hidden="true"></span>
    <div><p>${a.simulation_id ? `<a class="mono" href="#/simulations/${esc(a.simulation_id)}">${esc(a.simulation_id)}</a> ` : ""}${esc(a.message)}</p>
    <small class="muted">${esc(a.actor)} · ${esc(when(a.created_at))}</small></div></li>`).join("")}</ol>`;
}

// ----------------------------------------------------------------- simulations list
async function simulationsView() {
  const t0 = navSeq;
  const view = shell("simulations");
  const body = head(view, "Simulations", "Every simulation targets exactly one opted-in Papay user.",
    `<a class="btn btn--primary" href="#/new">${icon("plus", 16)}New simulation</a>`);
  body.innerHTML = `<div class="toolbar">
      <label class="input">${icon("search", 16)}<span class="sr-only">Search</span><input id="sim-search" type="search" placeholder="Search ID, name or email" maxlength="100"></label>
      <label class="input"><span class="sr-only">Status</span><select id="sim-status"><option value="">All statuses</option><option value="active">Active</option>${Object.entries(STATUS).map(([k, [l]]) => `<option value="${k}">${l}</option>`).join("")}</select></label>
    </div><div id="sim-table"></div>`;
  const load = async () => {
    const box = $("#sim-table");
    try {
      const search = $("#sim-search").value.trim().replace(/[^\w .@+'-]/g, "");
      const { simulations } = await lab.simulations({ status: $("#sim-status").value, search });
      if (!live(t0)) return;
      box.innerHTML = simulations.length ? table(
        ["Simulation", "Type", "Target", "Severity", "Status", "Created"],
        simulations.map((s) => [
          `<a class="mono strong" href="#/simulations/${esc(s.id)}">${esc(s.id)}</a>`, esc(s.title),
          `${esc(s.target_name)}<small class="muted block">${esc(s.target_email)}</small>`,
          severityPill(s.severity), statusPill(s.status), esc(when(s.created_at)),
        ])) : empty("flask-conical", "No simulations", "Nothing matches. Create one with New simulation.");
    } catch (err) { box.innerHTML = errorBox(err); }
  };
  let t;
  $("#sim-search").addEventListener("input", () => { clearTimeout(t); t = setTimeout(load, 300); });
  $("#sim-status").addEventListener("change", load);
  await load();
}

function table(headers, rows, cls = "") {
  return `<div class="table-wrap"><table class="table ${cls}"><thead><tr>${headers.map((h) => `<th scope="col">${esc(h)}</th>`).join("")}</tr></thead>
    <tbody>${rows.map((r) => `<tr>${r.map((c, i) => `<td data-label="${esc(headers[i])}">${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}

// ----------------------------------------------------------------- new simulation
async function newView() {
  const t0 = navSeq;
  const view = shell("simulations");
  const body = head(view, "New simulation", "Pick a scenario and exactly one eligible user. Papay re-checks eligibility on the server.");
  let types;
  try { types = (await lab.types()).types; } catch (err) { if (live(t0)) body.innerHTML = errorBox(err); return; }
  if (!live(t0)) return;
  const state = { type: types[0].id, target: null, search: "", eligible: true, offset: 0 };
  body.innerHTML = `<form id="new-sim" class="stack" novalidate>
    <section class="panel"><h2><span class="step">1</span>Scenario</h2>
      <div class="type-grid">${types.map((t, i) => `<label class="type-card"><input type="radio" name="type" value="${esc(t.id)}" ${i === 0 ? "checked" : ""}>
        <span class="type-body"><strong>${esc(t.label)}</strong><span class="muted">${esc(t.what_happened)}</span><span>${severityPill(t.severity)}</span></span></label>`).join("")}</div>
    </section>
    <section class="panel"><h2><span class="step">2</span>Target user</h2>
      <div class="toolbar">
        <label class="input">${icon("search", 16)}<span class="sr-only">Search users</span><input id="t-search" type="search" placeholder="Search name, email or user ID" maxlength="100"></label>
        <label class="check"><input id="t-eligible" type="checkbox" checked> Eligible only</label>
      </div>
      <div id="targets"></div>
      <p class="selected" id="t-selected">${icon("user", 16)}<span>No user selected</span></p>
    </section>
    <section class="panel"><h2><span class="step">3</span>Details</h2>
      <div class="form-grid">
        <label class="field"><span>Severity</span><select id="severity"><option value="">Scenario default</option><option>low</option><option>medium</option><option>high</option><option>critical</option></select></label>
        <label class="field" id="ransom-field"><span>Simulated ransom (virtual Rupiah)</span><input id="ransom" type="number" min="10000" max="1000000" step="1000" value="50000"></label>
        <label class="field field--wide"><span>Note (optional)</span><input id="note" maxlength="200" placeholder="e.g. Class exercise, week 3"></label>
      </div>
      <p class="notice">${icon("shield-check", 18)}<span>Status-only: no file, device, wallet or transaction is touched. The target sees a clearly labelled SIMULATION.</span></p>
      <p class="form-error" hidden></p>
      <div class="form-actions"><a class="btn btn--ghost" href="#/simulations">Cancel</a><button type="submit" class="btn btn--primary" id="create-btn" disabled>${icon("flask-conical", 16)}Create simulation</button></div>
    </section></form>`;

  const syncType = () => {
    state.type = $("input[name=type]:checked").value;
    $("#ransom-field").hidden = state.type !== "ransomware";
  };
  const syncSelected = () => {
    $("#t-selected span").textContent = state.target ? `${state.target.full_name} · ${state.target.email} · ${state.target.id}` : "No user selected";
    $("#t-selected").classList.toggle("is-set", Boolean(state.target));
    $("#create-btn").disabled = !state.target;
  };
  const loadTargets = async () => {
    const box = $("#targets");
    try {
      const data = await lab.targets({ search: state.search, eligible: state.eligible, offset: state.offset, limit: 8 });
      if (!live(t0)) return;
      box.innerHTML = data.users.length ? table(["", "User", "User ID", "Role", "Status", "Consent"], data.users.map((u) => [
        `<input type="radio" name="target" value="${esc(u.id)}" aria-label="Select ${esc(u.full_name)}" ${u.eligible ? "" : "disabled"} ${state.target?.id === u.id ? "checked" : ""}>`,
        `<strong>${esc(u.full_name)}</strong><small class="muted block">${esc(u.email)}</small>`,
        `<span class="mono">${esc(u.id)}</span>`,
        pill([u.role === "admin" ? "Admin" : "User", u.role === "admin" ? "info" : "neutral"]),
        pill([u.account_status === "active" ? "Active" : "Suspended", u.account_status === "active" ? "good" : "critical"]),
        u.eligible ? pill(["Opted in", "good"]) : pill([REASON[u.ineligible_reason] || "Ineligible", "neutral"]),
      ]), "table--select") + pager(data.total, state.offset, 8) : empty("users", "No users", state.eligible ? "No opted-in users match. Users opt in under Papay → Pengaturan → Simulasi Keamanan." : "No users match.");
      $$("input[name=target]", box).forEach((r) => r.addEventListener("change", () => {
        state.target = data.users.find((u) => u.id === r.value);
        syncSelected();
      }));
      $$("[data-page]", box).forEach((b) => b.addEventListener("click", () => { state.offset = Number(b.dataset.page); loadTargets(); }));
    } catch (err) { box.innerHTML = errorBox(err); }
  };
  $$("input[name=type]").forEach((r) => r.addEventListener("change", syncType));
  let t;
  $("#t-search").addEventListener("input", (e) => { clearTimeout(t); t = setTimeout(() => { state.search = e.target.value.trim().replace(/[^\w .@+'-]/g, ""); state.offset = 0; loadTargets(); }, 300); });
  $("#t-eligible").addEventListener("change", (e) => { state.eligible = e.target.checked; state.offset = 0; loadTargets(); });
  syncType();
  syncSelected();
  await loadTargets();
  if (!live(t0)) return; // the user navigated away while targets were loading

  $("#new-sim").addEventListener("submit", async (e) => {
    e.preventDefault();
    const err = $("#new-sim .form-error");
    err.hidden = true;
    const payload = { simulation_type: state.type, target_user_id: state.target?.id };
    if ($("#severity").value) payload.severity = $("#severity").value;
    if (state.type === "ransomware") payload.ransom_amount = Number($("#ransom").value);
    if ($("#note").value.trim()) payload.note = $("#note").value.trim();
    $("#create-btn").disabled = true;
    try {
      const { simulation } = await lab.create(payload);
      toast(`${simulation.id} created`, "success");
      location.hash = `#/simulations/${simulation.id}`;
    } catch (ex) {
      err.textContent = ex.details?.fields ? Object.entries(ex.details.fields).map(([k, v]) => `${k}: ${v}`).join(" ") : ex.message;
      err.hidden = false;
      $("#create-btn").disabled = false;
      if (ex.code === "target_ineligible") { state.target = null; syncSelected(); loadTargets(); }
    }
  });
}

function pager(total, offset, size) {
  if (total <= size) return "";
  return `<div class="pager"><span class="muted">${offset + 1}–${Math.min(offset + size, total)} of ${total}</span>
    <button type="button" class="btn btn--ghost btn--sm" data-page="${Math.max(0, offset - size)}" ${offset === 0 ? "disabled" : ""}>${icon("chevron-left", 14)}Prev</button>
    <button type="button" class="btn btn--ghost btn--sm" data-page="${offset + size}" ${offset + size >= total ? "disabled" : ""}>Next${icon("chevron-right", 14)}</button></div>`;
}

// ----------------------------------------------------------------- simulation detail
const LIFECYCLE = ["created", "running", "detected", "contained", "resolved"];

async function detailView(id) {
  const t0 = navSeq;
  const view = shell("simulations");
  view.innerHTML = `<div class="panel skeleton tall"></div>`;
  let sim;
  try { sim = (await lab.simulation(id)).simulation; } catch (err) { if (live(t0)) view.innerHTML = errorBox(err); return; }
  if (!live(t0)) return;
  const sc = sim.scenario;
  const reached = (s) => (s === "created" ? true : Boolean(sim[{ running: "started_at", detected: "detected_at", contained: "contained_at", resolved: "resolved_at" }[s]]));
  view.innerHTML = `
    <a class="back" href="#/simulations">${icon("chevron-left", 16)}All simulations</a>
    <div class="page-head"><div>
        <p class="eyebrow">${simBadge()}<span class="mono">${esc(sim.id)}</span></p>
        <h1>${esc(sim.title)}</h1>
        <p class="muted">${esc(sim.environment)} · Target ${esc(sim.target_name)} (${esc(sim.target_email)})</p>
      </div><div class="head-actions" id="actions">${sim.allowed_transitions.map((to) => {
        const [label, ic, kind] = ACTION[to];
        return `<button type="button" class="btn btn--${kind}" data-to="${to}">${icon(ic, 16)}${label}</button>`;
      }).join("")}</div></div>
    <ol class="stepper" aria-label="Lifecycle">${LIFECYCLE.map((s) => `<li class="${reached(s) ? "is-done" : ""} ${sim.status === s ? "is-current" : ""}">
      <span class="step-dot">${icon(STATUS[s][2], 14)}</span><span>${STATUS[s][0]}</span></li>`).join("")}
      ${sim.status === "stopped" ? `<li class="is-current is-stopped"><span class="step-dot">${icon("circle-x", 14)}</span><span>Stopped</span></li>` : ""}</ol>
    <div class="grid-2">
      <section class="panel"><h2>Details</h2><dl class="facts">
        <div><dt>Incident ID</dt><dd class="mono">${esc(sim.id)}</dd></div>
        <div><dt>Status</dt><dd>${statusPill(sim.status)}</dd></div>
        <div><dt>Severity</dt><dd>${severityPill(sim.severity)}</dd></div>
        <div><dt>Target user ID</dt><dd class="mono">${esc(sim.target_user_id)}</dd></div>
        <div><dt>Launched by (real attacker)</dt><dd>${esc(sim.created_by_email)}</dd></div>
        ${sim.attacker_indicators ? `<div><dt>Shown to victim (fictional)</dt><dd><span class="mono">${esc(sim.attacker_indicators.alias)}</span> · <span class="mono">${esc(sim.attacker_indicators.ip)}</span><small class="muted block">${esc(sim.attacker_indicators.device)} · ${esc(sim.attacker_indicators.location)}</small></dd></div>` : ""}
        <div><dt>Created</dt><dd>${esc(when(sim.created_at))}</dd></div>
        <div><dt>Started</dt><dd>${esc(when(sim.started_at))}</dd></div>
        <div><dt>Detected</dt><dd>${esc(when(sim.detected_at))}</dd></div>
        <div><dt>Ended</dt><dd>${esc(when(sim.resolved_at || sim.stopped_at))}</dd></div>
        <div><dt>Event delivery</dt><dd>${pill(DELIVERY[sim.delivery_status] || [sim.delivery_status, "neutral"])}</dd></div>
        ${sim.ransom_amount ? `<div><dt>Simulated ransom</dt><dd>${esc(rupiah(sim.ransom_amount))} ${pill(PAYMENT[sim.payment_status] || [sim.payment_status, "neutral"])}${sim.paid_at ? `<small class="muted block">Paid ${esc(when(sim.paid_at))} with virtual balance</small>` : ""}</dd></div>` : ""}
        ${sim.note ? `<div><dt>Note</dt><dd>${esc(sim.note)}</dd></div>` : ""}
      </dl></section>
      <section class="panel"><h2>Scenario</h2>
        <h3>What happens</h3><p>${esc(sc.what_happened)}</p>
        <h3>Why the alert fires</h3><p>${esc(sc.why_alert)}</p>
        <h3>Red flags</h3><ul class="list">${sc.red_flags.map((f) => `<li>${esc(f)}</li>`).join("")}</ul>
        <h3>Recommended defensive actions</h3><ul class="list list--check">${sc.recommended_actions.map((f) => `<li>${icon("shield-check", 14)}${esc(f)}</li>`).join("")}</ul>
      </section>
    </div>
    ${sim.affected_items.length ? `<section class="panel"><h2>Synthetic affected documents</h2>
      <p class="muted small">Names and statuses only. No real file exists or is changed.</p>
      ${table(["#", "Document", "Kind", "Status", "Recovered by"], sim.affected_items.map((i) => [
        esc(i.position), `<span class="mono">${esc(i.name)}</span>`, esc(i.kind), pill(ITEM_STATUS[i.status]), esc(i.recovered_by ? i.recovered_by.replace("_", " ") : "–")]))}</section>` : ""}
    <section class="panel"><div class="panel-head"><h2>Event delivery to Papay</h2>
      ${sim.deliveries.some((d) => d.status === "failed") ? `<button type="button" class="btn btn--outline btn--sm" id="retry">${icon("refresh-cw", 14)}Retry failed</button>` : ""}</div>
      ${sim.deliveries.length ? table(["Message", "Status", "Attempts", "Last error", "Updated"], sim.deliveries.map((d) => [
        esc(KIND(d.kind)), pill(DELIVERY[d.status] || [d.status, "neutral"]), esc(d.attempts),
        d.last_error ? `<span class="small">${esc(d.last_error)}</span>` : "–", esc(when(d.delivered_at || d.updated_at))]))
        : `<p class="muted small">${icon("info", 14)} Nothing is sent to Papay until the simulation starts.</p>`}
    </section>
    <section class="panel"><h2>Timeline</h2>${activityList([...sim.timeline].reverse().map((t) => ({ ...t, simulation_id: null })))}</section>`;
  $("#retry", view)?.addEventListener("click", async (e) => {
    e.currentTarget.disabled = true;
    try { await lab.retryDelivery(sim.id); toast("Retry sent", "success"); } catch (err) { toast(err.message, "error"); }
    detailView(sim.id);
  });
  $$("[data-to]", view).forEach((btn) => btn.addEventListener("click", async () => {
    const to = btn.dataset.to;
    if (to === "stopped" && !confirm(`Stop ${sim.id}? This ends the simulation.`)) return;
    $$("[data-to]", view).forEach((b) => (b.disabled = true));
    try {
      await lab.transition(sim.id, to);
      toast(`${sim.id}: ${STATUS[to][0]}`, "success");
      detailView(sim.id);
    } catch (err) {
      toast(err.message, "error");
      $$("[data-to]", view).forEach((b) => (b.disabled = false));
    }
  }));
}

// ----------------------------------------------------------------- incidents
async function incidentsView() {
  const t0 = navSeq;
  const view = shell("incidents");
  const body = head(view, "Incidents", "An incident is opened when a simulation starts.");
  try {
    const { incidents } = await lab.incidents();
    if (!live(t0)) return;
    body.innerHTML = incidents.length ? table(["Incident", "Severity", "Target user", "Type", "Status", "Started", "Delivery"], incidents.map((i) => [
      `<a class="mono strong" href="#/simulations/${esc(i.incident_id)}">${esc(i.incident_id)}</a>`,
      severityPill(i.severity), `${esc(i.target_name)}<small class="muted block">${esc(i.target_email)}</small>`,
      esc(i.title), statusPill(i.status), esc(when(i.started_at)), pill(DELIVERY[i.delivery_status] || [i.delivery_status, "neutral"]),
    ])) : empty("shield-check", "No incidents", "Start a simulation to open an incident.");
  } catch (err) { if (live(t0)) body.innerHTML = errorBox(err); }
}

// ----------------------------------------------------------------- monitoring
async function monitoringView() {
  const t0 = navSeq;
  const view = shell("monitoring");
  const body = head(view, "Monitoring", "Security events, event delivery to Papay and the simulation activity log.",
    `<button type="button" class="btn btn--ghost" id="refresh">${icon("refresh-cw", 16)}Refresh</button>`);
  const render = async () => {
    try {
      const [{ simulations }, { activity }, { deliveries }] = await Promise.all([lab.simulations({ limit: 200 }), lab.activity(), lab.deliveries()]);
      if (!live(t0)) return;
      const counts = { pending: 0, delivered: 0, failed: 0, rejected: 0 };
      deliveries.forEach((d) => { counts[d.status] = (counts[d.status] || 0) + 1; });
      const failed = deliveries.filter((d) => d.status === "failed" || d.status === "rejected");
      const events = simulations.filter((s) => s.started_at).slice(0, 8);
      body.innerHTML = `<div class="grid-2">
        <section class="panel"><h2>Event delivery to Papay</h2>
          <div class="kpis kpis--compact">${Object.entries(counts).map(([k, v]) => `<div class="kpi kpi--${DELIVERY[k][1]}"><small>${DELIVERY[k][0]}</small><strong>${v}</strong></div>`).join("")}</div>
          <h3>Failed and rejected deliveries</h3>${failed.length ? table(["Simulation", "Message", "Status", "Attempts", "Error"], failed.map((d) => [
            `<a class="mono" href="#/simulations/${esc(d.simulation_id)}">${esc(d.simulation_id)}</a><small class="muted block">${esc(d.target_email)}</small>`,
            esc(KIND(d.kind)), pill(DELIVERY[d.status]), esc(d.attempts), `<span class="small">${esc(d.last_error || "–")}</span>`]))
            : `<p class="muted small">${icon("circle-check", 14)} No failed deliveries.</p>`}
        </section>
        <section class="panel"><h2>Recent security events</h2>${events.length ? `<ul class="events">${events.map((s) => `<li>
          ${severityPill(s.severity)}<div><a class="mono" href="#/simulations/${esc(s.id)}">${esc(s.id)}</a> ${esc(s.title)}<small class="muted block">${esc(s.target_email)} · ${esc(when(s.detected_at || s.started_at))}</small></div>${statusPill(s.status)}</li>`).join("")}</ul>`
          : empty("activity", "No events yet", "Events appear when simulations run.")}</section>
      </div>
      <section class="panel"><h2>Activity log</h2>${activityList(activity)}</section>`;
    } catch (err) { if (live(t0)) body.innerHTML = errorBox(err); }
  };
  $("#refresh").addEventListener("click", render);
  await render();
}

// ----------------------------------------------------------------- reports
async function reportsView() {
  const t0 = navSeq;
  const view = shell("reports");
  const body = head(view, "Reports", "Simulation report: target, type, timings, final status and event delivery.",
    `<button type="button" class="btn btn--ghost" data-dl="json">${icon("download", 16)}JSON</button><button type="button" class="btn btn--primary" data-dl="csv">${icon("download", 16)}CSV</button>`);
  $$("[data-dl]", view).forEach((b) => b.addEventListener("click", async () => {
    try { await lab.download(b.dataset.dl); toast(`Report downloaded (${b.dataset.dl.toUpperCase()})`, "success"); } catch (err) { toast(err.message, "error"); }
  }));
  try {
    const { simulations } = await lab.simulations({ limit: 200 });
    if (!live(t0)) return;
    body.innerHTML = simulations.length ? table(["Simulation", "Target user", "Type", "Start", "Detection", "End", "Final status", "Delivery"], simulations.map((s) => [
      `<a class="mono" href="#/simulations/${esc(s.id)}">${esc(s.id)}</a>`, `${esc(s.target_email)}<small class="muted block mono">${esc(s.target_user_id)}</small>`,
      esc(s.title), esc(when(s.started_at)), esc(when(s.detected_at)), esc(when(s.resolved_at || s.stopped_at)), statusPill(s.status),
      pill(DELIVERY[s.delivery_status] || [s.delivery_status, "neutral"]),
    ]), "table--report") : empty("chart-column", "Nothing to report", "Reports list every simulation once created.");
  } catch (err) { if (live(t0)) body.innerHTML = errorBox(err); }
}

// ----------------------------------------------------------------- router
const ROUTES = { overview: overviewView, simulations: simulationsView, new: newView, incidents: incidentsView, monitoring: monitoringView, reports: reportsView };

async function route() {
  navSeq += 1;
  const [, page = "overview", arg] = (location.hash || "#/overview").split("/");
  if (!lab.hasSession() || page === "login") {
    if (page !== "login") { location.hash = "#/login"; return; }
    return loginView();
  }
  if (!admin) {
    try { admin = (await lab.me()).admin; } catch (err) { if (err instanceof ApiError && err.status === 401) return; return void ($("#app").innerHTML = errorBox(err)); }
  }
  const mine = navSeq;
  if (page === "simulations" && arg) {
    if (!/^SIM-\d{4}-\d{3,6}$/.test(arg)) { location.hash = "#/simulations"; return; }
    await detailView(arg);
  } else {
    await (ROUTES[page] || overviewView)();
  }
  if (!live(mine)) return;
  document.title = `${(NAV.find(([id]) => id === page) || [, "Simulation"])[1]} · Papay Security Lab`;
  $("#view")?.focus({ preventScroll: true });
  document.body.dataset.ready = page;
}

setUnauthorizedHandler(() => { admin = null; location.hash = "#/login"; });
window.addEventListener("hashchange", route);
route();
