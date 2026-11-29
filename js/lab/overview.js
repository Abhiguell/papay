// Security Lab - Simulation Overview
import {
  $, $$, icon, toast, escapeHtml, openSheet, setBusy, lab, initLabPage, tile, emptyPanel, feedItem,
  stepper, runStep, fmtNum, fmtPct, fmtTime, STATE_LABEL, STEP_ORDER, STEP_LABEL, confirmAction,
} from "./core.js";
import { columnChart, barList } from "./charts.js";
import { setFieldError } from "../ui.js";
import { showRansomDemand } from "./ransom.js";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
const SEVERITY_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

export function init() {
  return initLabPage("lab-overview", render);
}

async function render(root) {
  const [stats, { sessions }] = await Promise.all([lab.get("/stats"), lab.get("/sessions")]);
  const rec = stats.recovery;

  root.innerHTML = `
    <section class="tiles tiles--5" aria-label="Summary statistics">
      ${tile("Simulation sessions", fmtNum(stats.total_sessions), "flask-conical", `${fmtNum(stats.sessions_by_state.recovered || 0)} completed`)}
      ${tile("Affected files", fmtNum(stats.affected_files), "file-lock", "Synthetic documents locked")}
      ${tile("Active incidents", fmtNum(stats.active_incidents), "shield-alert", "Open or contained")}
      ${tile("Detections", fmtNum(stats.detections), "activity", "Integrity and behaviour alerts")}
      ${tile("Recovery success", fmtPct(rec.success_rate), "rotate-ccw", rec.attempted ? `${fmtNum(rec.restored)} of ${fmtNum(rec.attempted)} files` : "No recovery yet")}
    </section>

    <div class="lab-grid lab-grid--2">
      <section class="panel" id="chart-sessions"></section>
      <section class="panel" id="chart-severity"></section>
    </div>

    <div class="lab-grid lab-grid--main">
      <section class="panel">
        <div class="panel-head">
          <div><h2>Simulation sessions</h2><p>Each session runs the incident lifecycle on its own synthetic documents.</p></div>
          <button type="button" class="btn btn-primary btn-sm" id="new-session">${icon("plus", 16)} New simulation</button>
        </div>
        <div class="session-list" id="sessions"></div>
      </section>
      <section class="panel">
        <div class="panel-head"><h2>Recent activity</h2></div>
        <div class="feed">${stats.recent_events.length ? stats.recent_events.map((e) => feedItem(e, { showSession: true })).join("") : emptyPanel("activity", "No activity yet", "Events appear here as simulations run.")}</div>
      </section>
    </div>`;

  columnChart($("#chart-sessions", root), {
    title: "Affected vs restored files by session",
    series: [
      { key: "affected", label: "Affected", color: "--series-1" },
      { key: "restored", label: "Restored", color: "--series-2" },
    ],
    rows: stats.sessions.map((s) => ({ label: s.name, values: { affected: s.affected, restored: s.restored } })),
    empty: "Run a simulation to see affected and restored files.",
  });
  barList($("#chart-severity", root), {
    title: "Security events by severity",
    seriesLabel: "Events",
    rows: SEVERITY_ORDER.map((k) => ({ label: SEVERITY_LABEL[k], value: stats.events_by_severity[k] || 0 })),
    empty: "No security events recorded yet.",
  });

  renderSessions($("#sessions", root), sessions);
  $("#new-session", root).addEventListener("click", () => newSessionSheet());
}

function renderSessions(container, sessions) {
  if (!sessions.length) {
    container.innerHTML = emptyPanel("flask-conical", "No simulations yet", "Create your first session to generate synthetic financial documents.");
    return;
  }
  container.innerHTML = sessions.map((s) => {
    const done = STEP_ORDER.indexOf(s.next_step);
    const pct = s.state === "recovered" ? 100 : Math.round(((done < 0 ? 0 : done) / STEP_ORDER.length) * 100);
    return `<article class="session-card" data-id="${s.id}">
      <div class="session-card-head">
        <div><h3>${escapeHtml(s.name)}</h3>
          <p class="meta">${fmtNum(s.document_count)} documents · seed ${s.seed} · created ${fmtTime(s.created_at)}</p>
          <p class="meta">Entry: ${escapeHtml(s.access?.label || "not recorded")} · If paid: ${escapeHtml(s.attacker_response_label)}</p></div>
        <span class="status status--${s.state === "recovered" ? "good" : s.state === "created" ? "neutral" : "info"}">${icon(s.state === "recovered" ? "circle-check" : "activity", 13)}${escapeHtml(STATE_LABEL[s.state])}</span>
      </div>
      <div class="progress" aria-hidden="true"><span style="width:${pct}%"></span></div>
      ${stepper(s)}
      <div class="panel-actions">
        ${s.next_step ? `<button type="button" class="btn btn-primary btn-sm" data-step="${s.next_step}">${icon("play", 14)} Run ${escapeHtml(STEP_LABEL[s.next_step])}</button>` : ""}
        ${s.backup_allowed ? `<button type="button" class="btn btn-soft btn-sm" data-step="backup">${icon("archive", 14)} Create backup</button>` : ""}
        ${s.next_step ? `<button type="button" class="btn btn-ghost btn-sm" data-run-all>${icon("refresh-cw", 14)} Run remaining steps</button>` : ""}
        <a class="btn btn-ghost btn-sm" href="lab-incidents.html?session=${s.id}">${icon("shield-alert", 14)} Incidents</a>
        <a class="btn btn-ghost btn-sm" href="lab-reports.html?session=${s.id}">${icon("chart-column", 14)} Report</a>
        <button type="button" class="btn btn-danger-soft btn-sm" data-delete aria-label="Delete ${escapeHtml(s.name)}">${icon("trash", 14)}</button>
      </div>
    </article>`;
  }).join("");

  container.addEventListener("click", async (e) => {
    const card = e.target.closest(".session-card");
    if (!card) return;
    const session = sessions.find((s) => s.id === card.dataset.id);
    const stepBtn = e.target.closest("[data-step]");
    if (stepBtn) {
      let res;
      try { res = await runStep(session, stepBtn.dataset.step, stepBtn); } catch { return; }
      await reload();
      if (stepBtn.dataset.step === "notify" && res?.session?.open_demand) {
        showRansomDemand(res.session, res.session.open_demand, { onChange: reload });
      }
      return;
    }
    const allBtn = e.target.closest("[data-run-all]");
    if (allBtn) {
      const ok = await confirmAction({
        title: "Run remaining steps",
        text: `This runs every remaining lifecycle step for '${session.name}' in order${session.backup_allowed ? ". No backup has been taken yet, so recovery will fail; take a backup first if you want to demonstrate a successful restore" : ""}.`,
        confirmText: "Run remaining steps",
      });
      if (!ok) return;
      setBusy(allBtn, true, "Running...");
      try {
        let next = session.next_step;
        while (next) {
          const res = await lab.post(`/sessions/${session.id}/steps/${next}`);
          next = res.session.next_step;
        }
        toast("Scenario completed", "success");
      } catch (err) {
        toast(err.message, "error");
      }
      return reload();
    }
    if (e.target.closest("[data-delete]")) {
      const ok = await confirmAction({
        title: "Delete session",
        text: `Delete '${session.name}' with its synthetic documents, backups, events and reports? This cannot be undone.`,
        confirmText: "Delete session",
        danger: true,
      });
      if (!ok) return;
      try {
        await lab.del(`/sessions/${session.id}`);
        toast("Session deleted", "success");
      } catch (err) {
        toast(err.message, "error");
      }
      reload();
    }
  });
}

function reload() {
  return init();
}

async function newSessionSheet() {
  let meta;
  try { meta = await lab.get("/meta"); } catch (err) { return toast(err.message, "error"); }
  const form = document.createElement("form");
  form.className = "stack";
  form.noValidate = true;
  form.innerHTML = `
    <p class="muted">The lab generates fictional invoices, payroll registers, statements and contracts inside its own sandbox folder.</p>
    <div class="field"><label for="ns-name">Session name</label>
      <div class="input-wrap">${icon("flask-conical", 18)}<input id="ns-name" maxlength="60" value="Finance team exercise" autocomplete="off"></div></div>
    <div class="field"><label for="ns-count">Synthetic documents</label>
      <div class="input-wrap">${icon("file-text", 18)}<input id="ns-count" type="number" min="5" max="200" value="24"></div>
      <p class="field-hint">Between 5 and 200.</p></div>
    <div class="field"><label for="ns-seed">Seed (optional)</label>
      <div class="input-wrap">${icon("hash", 18)}<input id="ns-seed" type="number" min="0" max="999999" placeholder="Random"></div>
      <p class="field-hint">The same seed regenerates identical documents, useful for repeatable demonstrations.</p></div>
    <div class="field"><label for="ns-access">How the attacker gets in</label>
      <div class="input-wrap">${icon("shield-alert", 18)}<select id="ns-access">${meta.access_scenarios.map((a) => `<option value="${a.id}">${escapeHtml(a.label)}</option>`).join("")}<option value="random">Random</option></select></div>
      <p class="field-hint" id="ns-access-hint"></p></div>
    <div class="field"><label for="ns-response">If the ransom is paid, the attacker...</label>
      <div class="input-wrap">${icon("banknote", 18)}<select id="ns-response">${meta.attacker_responses.map((r) => `<option value="${r.id}">${escapeHtml(r.label)}</option>`).join("")}<option value="random">Random (hidden until paid)</option></select></div>
      <p class="field-hint">Instructor setting: decide what paying will teach in this run.</p></div>
    <button type="submit" class="btn btn-primary btn-block">Create session</button>`;
  const sheet = openSheet({ title: "New simulation", body: form });
  const accessSel = $("#ns-access", form);
  const hint = () => {
    const a = meta.access_scenarios.find((x) => x.id === accessSel.value);
    $("#ns-access-hint", form).textContent = a ? a.summary : "One of the scenarios is picked from the seed.";
  };
  accessSel.addEventListener("change", hint);
  hint();
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = $("#ns-name", form);
    const count = $("#ns-count", form);
    const seed = $("#ns-seed", form);
    const n = Number(count.value);
    const nameOk = /^[\w .,()'-]{3,60}$/u.test(name.value.trim());
    setFieldError(name, nameOk ? "" : "3-60 letters, numbers, spaces or . , ( ) ' -");
    const countOk = Number.isInteger(n) && n >= 5 && n <= 200;
    setFieldError(count, countOk ? "" : "Enter a whole number from 5 to 200.");
    const s = seed.value === "" ? undefined : Number(seed.value);
    const seedOk = s === undefined || (Number.isInteger(s) && s >= 0 && s <= 999999);
    setFieldError(seed, seedOk ? "" : "0 to 999999, or leave empty.");
    if (!nameOk || !countOk || !seedOk) return;
    const btn = $("button[type=submit]", form);
    setBusy(btn, true, "Creating...");
    try {
      await lab.post("/sessions", {
        name: name.value.trim(), document_count: n, ...(s === undefined ? {} : { seed: s }),
        access_vector: accessSel.value, attacker_response: $("#ns-response", form).value,
      });
      sheet.close();
      toast("Session created", "success");
      reload();
    } catch (err) {
      setBusy(btn, false);
      toast(err.message, "error");
    }
  });
}
