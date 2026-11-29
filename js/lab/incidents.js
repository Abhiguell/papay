// Security Lab - Incident Management (lifecycle, incidents, notifications, timeline)
import {
  $, $$, icon, escapeHtml, lab, initLabPage, emptyPanel, feedItem, status, stepper, runStep,
  sessionPicker, fmtNum, fmtTime, fmtRansom, STEP_LABEL, STATE_LABEL,
} from "./core.js";
import { showRansomDemand, processPapayReturn, demandCard, isPostponed } from "./ransom.js";

const STAGES = ["all", "generate", "backup", "discover", "analyze", "impact", "detect", "notify", "payment", "recover", "monitor"];

export function init() {
  return initLabPage("lab-incidents", async (root) => {
    root.innerHTML = `<section class="panel" id="picker"></section><div id="view" class="lab-root"></div>`;
    await sessionPicker($("#picker", root), (s) => load($("#view", root), s.id));
  });
}

async function load(view, sessionId, stage = "all") {
  const reload = () => load(view, sessionId, stage);
  // Coming back from Papay's payment page: record the payment first.
  const returned = await processPapayReturn(sessionId, { onChange: reload });
  const [{ session: s }, { incidents }, { notifications }, { events }, demands] = await Promise.all([
    lab.get(`/sessions/${sessionId}`),
    lab.get(`/sessions/${sessionId}/incidents`),
    lab.get(`/notifications?session_id=${sessionId}`),
    lab.get(`/sessions/${sessionId}/events?limit=600${stage === "all" ? "" : `&stage=${stage}`}`),
    lab.get(`/sessions/${sessionId}/demands`),
  ]);
  const notice = notifications.find((n) => n.kind === "ransom_notice");
  const alerts = notifications.filter((n) => n.kind !== "ransom_notice");

  view.innerHTML = `
    <section class="panel">
      <div class="panel-head">
        <div><h2>Incident lifecycle</h2><p>${escapeHtml(s.name)} · ${escapeHtml(STATE_LABEL[s.state])}</p></div>
        <div class="panel-actions">
          ${s.next_step ? `<button type="button" class="btn btn-primary btn-sm" data-step="${s.next_step}">${icon("play", 14)} Run ${escapeHtml(STEP_LABEL[s.next_step])}</button>` : status("resolved", "Scenario complete")}
          ${s.backup_allowed ? `<button type="button" class="btn btn-soft btn-sm" data-step="backup">${icon("archive", 14)} Create backup</button>` : ""}
        </div>
      </div>
      ${stepper(s)}
    </section>

    ${accessCard(s)}
    ${demandCard(s, demands)}

    <div class="lab-grid lab-grid--2">
      <section class="panel">
        <div class="panel-head"><h2>Incidents</h2></div>
        ${incidents.length ? incidents.map((i) => `<article class="session-card" style="margin-bottom:10px">
          <div class="session-card-head"><div><h3>${escapeHtml(i.title)}</h3><p class="meta">Opened ${fmtTime(i.opened_at)}${i.resolved_at ? ` · resolved ${fmtTime(i.resolved_at)}` : ""}</p></div>
            <div class="panel-actions">${status(i.severity)}${status(i.status)}</div></div>
          <p style="margin-top:10px;font-size:13.5px">${escapeHtml(i.summary)}</p>
          <p class="meta" style="margin-top:8px">${fmtNum(i.affected_files)} affected files</p>
        </article>`).join("") : emptyPanel("shield-check", "No incident yet", "An incident opens at the Notification step, after detection.")}
      </section>
      <section class="panel">
        <div class="panel-head"><h2>Notifications</h2></div>
        ${alerts.length ? alerts.map((n) => `<div class="alert-item">
          ${icon(n.kind === "recovery" ? "rotate-ccw" : "shield-alert", 20)}
          <div><h3>${escapeHtml(n.title)}</h3><p>${escapeHtml(n.body)}</p><p class="feed-meta">${fmtTime(n.created_at)}</p></div></div>`).join("")
          : emptyPanel("bell", "No notifications yet", "Alerts appear when the incident is raised.")}
      </section>
    </div>

    ${notice ? `<section class="notice-sim" aria-label="Simulated ransom notice">
      <span class="notice-sim-tag">${icon("flask-conical", 13)} Training simulation</span>
      <h3>${escapeHtml(notice.title)}</h3>
      <p>${escapeHtml(notice.body)}</p>
      <dl>
        <div><dt>Simulated demand</dt><dd>${fmtRansom(notice.details.demand_amount)} (training)</dd></div>
        <div><dt>Affected synthetic files</dt><dd>${fmtNum(notice.details.affected_files)}</dd></div>
        <div><dt>Shown</dt><dd>${fmtTime(notice.created_at)}</dd></div>
      </dl>
      <div class="panel-actions" style="margin-top:14px">
        <a class="btn btn-ghost btn-sm" href="lab-recovery.html?session=${s.id}">${icon("rotate-ccw", 14)} Recover from backup</a>
        <a class="btn btn-ghost btn-sm" href="lab-payment.html?session=${s.id}">${icon("banknote", 14)} Discuss mock payment</a>
      </div>
    </section>` : ""}

    <section class="panel">
      <div class="panel-head">
        <div><h2>Incident timeline</h2><p>${fmtNum(events.length)} events</p></div>
        <div class="field" style="min-width:180px"><label for="stage" class="sr-only">Filter by stage</label>
          <div class="input-wrap" style="min-height:40px">${icon("funnel", 16)}<select id="stage" style="height:36px">${STAGES.map((st) => `<option value="${st}" ${st === stage ? "selected" : ""}>${st === "all" ? "All stages" : st}</option>`).join("")}</select></div></div>
      </div>
      <div class="feed timeline">${events.length ? events.map((e) => feedItem(e)).join("") : emptyPanel("clock", "No events", "Nothing recorded for this filter.")}</div>
    </section>`;

  $$("[data-step]", view).forEach((btn) => btn.addEventListener("click", async () => {
    let res;
    try { res = await runStep(s, btn.dataset.step, btn); } catch { return; }
    await load(view, sessionId, stage);
    if (btn.dataset.step === "notify" && res?.session?.open_demand) {
      showRansomDemand(res.session, res.session.open_demand, { onChange: reload });
    }
  }));
  $("[data-open-demand]", view)?.addEventListener("click", () => showRansomDemand(s, s.open_demand, { onChange: reload }));
  // The demand pops up by itself until the responder decides or closes it.
  if (!returned && s.open_demand && !isPostponed(s.open_demand) && !document.querySelector(".sheet-backdrop")) {
    showRansomDemand(s, s.open_demand, { onChange: reload });
  }
  $("#stage", view).addEventListener("change", (e) => load(view, sessionId, e.target.value));
  notifications.filter((n) => !n.is_read).forEach((n) => lab.post(`/notifications/${n.id}/read`).catch(() => {}));
}

function accessCard(s) {
  if (!s.access) return "";
  const reached = !["created", "generated"].includes(s.state);
  const list = (items) => `<ul class="access-list">${items.map((i) => `<li>${escapeHtml(i)}</li>`).join("")}</ul>`;
  return `<section class="panel">
    <div class="panel-head"><div><h2>Attack entry point</h2><p>${escapeHtml(s.access.label)} · ${escapeHtml(s.access.summary)}</p></div>
      ${reached ? status("high", "Attacker inside") : status("pending", "Not reached yet")}</div>
    ${reached ? `<div class="access-cols">
      <div><h3>${icon("triangle-alert", 16)} Red flags</h3>${list(s.access.red_flags)}</div>
      <div><h3>${icon("activity", 16)} Missed detection opportunities</h3>${list(s.access.missed_detections)}</div>
      <div><h3>${icon("shield-check", 16)} Controls that prevent it</h3>${list(s.access.controls)}</div>
    </div>` : `<p class="muted" style="font-size:13.5px">Run the Initial access step to see how the fictional attacker got in.</p>`}
  </section>`;
}
