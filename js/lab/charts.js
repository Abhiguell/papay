// Small SVG chart helpers for the Security Lab (no external library).
// Colors come from CSS roles on body.lab (--series-1/2, validated for the dark
// lab surface). Text always uses text tokens, never series colors.
import { escapeHtml } from "../ui.js";
import { fmtNum } from "./core.js";

const SVG = "http://www.w3.org/2000/svg";

function niceMax(v) {
  if (v <= 4) return 4;
  const pow = 10 ** Math.floor(Math.log10(v));
  const n = v / pow;
  const step = n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10;
  return step * pow;
}

// Bar with 4px rounded data-end, flat at the baseline.
function barPath(x, y, w, h, r = 4) {
  if (h <= 0) return "";
  const rr = Math.min(r, w / 2, h);
  return `M${x},${y + h}V${y + rr}Q${x},${y} ${x + rr},${y}H${x + w - rr}Q${x + w},${y} ${x + w},${y + rr}V${y + h}Z`;
}
function hBarPath(x, y, w, h, r = 4) {
  if (w <= 0) return "";
  const rr = Math.min(r, h / 2, w);
  return `M${x},${y}H${x + w - rr}Q${x + w},${y} ${x + w},${y + rr}V${y + h - rr}Q${x + w},${y + h} ${x + w - rr},${y + h}H${x}Z`;
}

function el(tag, attrs = {}, text) {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  if (text !== undefined) n.textContent = text;
  return n;
}

function frame(container, { title, series, rows, columns }) {
  container.innerHTML = `
    <div class="panel-head"><h2>${escapeHtml(title)}</h2>
      <button type="button" class="btn btn-ghost btn-sm chart-toggle" aria-pressed="false">Table view</button></div>
    ${series.length > 1 ? `<div class="chart-legend">${series.map((s) => `<span><i style="background:var(${s.color})"></i>${escapeHtml(s.label)}</span>`).join("")}</div>` : ""}
    <div class="chart" role="img" aria-label="${escapeHtml(title)}"></div>
    <div class="table-wrap" hidden><table class="lab-table"><thead><tr>${columns.map((c, i) => `<th class="${i ? "num" : ""}">${escapeHtml(c)}</th>`).join("")}</tr></thead>
      <tbody>${rows.map((r) => `<tr><td>${escapeHtml(r.label)}</td>${series.map((s) => `<td class="num">${fmtNum(r.values[s.key])}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
  const chart = container.querySelector(".chart");
  const table = container.querySelector(".table-wrap");
  const toggle = container.querySelector(".chart-toggle");
  toggle.addEventListener("click", () => {
    const showTable = table.hidden;
    table.hidden = !showTable;
    chart.hidden = showTable;
    toggle.setAttribute("aria-pressed", String(showTable));
    toggle.textContent = showTable ? "Chart view" : "Table view";
  });
  return chart;
}

function tooltip(chart) {
  const tip = document.createElement("div");
  tip.className = "chart-tip";
  tip.hidden = true;
  chart.appendChild(tip);
  return {
    show(html, x, y) { tip.innerHTML = html; tip.hidden = false; tip.style.left = `${x}px`; tip.style.top = `${y}px`; },
    hide() { tip.hidden = true; },
  };
}

function observe(chart, draw) {
  let w = 0;
  const ro = new ResizeObserver(() => {
    const nw = Math.round(chart.clientWidth);
    if (nw && nw !== w) { w = nw; draw(nw); }
  });
  ro.observe(chart);
}

/** Vertical (grouped) column chart. rows: [{label, values: {key: n}}] */
export function columnChart(container, { title, series, rows, height = 240, empty = "No data yet." }) {
  const chart = frame(container, { title, series, rows, columns: ["Session", ...series.map((s) => s.label)] });
  if (!rows.length) { chart.innerHTML = `<p class="chart-empty">${escapeHtml(empty)}</p>`; return; }
  const tip = tooltip(chart);
  observe(chart, (width) => {
    chart.querySelector("svg")?.remove();
    const m = { top: 12, right: 8, bottom: 34, left: 40 };
    const pw = width - m.left - m.right;
    const ph = height - m.top - m.bottom;
    const max = niceMax(Math.max(1, ...rows.flatMap((r) => series.map((s) => r.values[s.key] || 0))));
    const svg = el("svg", { viewBox: `0 0 ${width} ${height}`, width, height });
    for (let i = 0; i <= 4; i++) {
      const v = (max / 4) * i;
      const y = m.top + ph - (v / max) * ph;
      svg.appendChild(el("line", { x1: m.left, x2: width - m.right, y1: y, y2: y, class: "grid-line" }));
      svg.appendChild(el("text", { x: m.left - 8, y: y + 4, "text-anchor": "end", class: "axis-label" }, fmtNum(v)));
    }
    const group = pw / rows.length;
    const gap = 2;
    const bw = Math.max(4, Math.min(26, (group * 0.62 - gap * (series.length - 1)) / series.length));
    const gw = bw * series.length + gap * (series.length - 1);
    rows.forEach((r, i) => {
      const gx = m.left + group * i + (group - gw) / 2;
      const hit = el("rect", { x: m.left + group * i, y: m.top, width: group, height: ph, fill: "transparent" });
      const bars = series.map((s, j) => {
        const v = r.values[s.key] || 0;
        const h = (v / max) * ph;
        const p = el("path", { d: barPath(gx + j * (bw + gap), m.top + ph - h, bw, h), style: `fill:var(${s.color})`, class: "bar" });
        svg.appendChild(p);
        return p;
      });
      const label = r.label.length > 14 ? `${r.label.slice(0, 13)}…` : r.label;
      if (group > 44 || i % Math.ceil(44 / group) === 0) {
        svg.appendChild(el("text", { x: m.left + group * i + group / 2, y: height - 12, "text-anchor": "middle", class: "axis-label" }, label));
      }
      hit.addEventListener("mouseenter", () => {
        chart.classList.add("is-hovering");
        bars.forEach((b) => b.classList.add("is-hover"));
        tip.show(`<strong>${escapeHtml(r.label)}</strong>${series.map((s) => `<span class="row"><i style="background:var(${s.color})"></i>${escapeHtml(s.label)}: ${fmtNum(r.values[s.key])}</span>`).join("")}`,
          m.left + group * i + group / 2, m.top + ph - (Math.max(...series.map((s) => r.values[s.key] || 0)) / max) * ph);
      });
      hit.addEventListener("mouseleave", () => {
        chart.classList.remove("is-hovering");
        bars.forEach((b) => b.classList.remove("is-hover"));
        tip.hide();
      });
      svg.appendChild(hit);
    });
    svg.appendChild(el("line", { x1: m.left, x2: width - m.right, y1: m.top + ph, y2: m.top + ph, style: "stroke:var(--line-strong)" }));
    chart.prepend(svg);
  });
}

/** Horizontal single-series bar list. rows: [{label, value}] */
export function barList(container, { title, rows, seriesLabel = "Events", color = "--series-1", empty = "No data yet." }) {
  const series = [{ key: "value", label: seriesLabel, color }];
  const tableRows = rows.map((r) => ({ label: r.label, values: { value: r.value } }));
  const chart = frame(container, { title, series, rows: tableRows, columns: ["Category", seriesLabel] });
  if (!rows.some((r) => r.value)) { chart.innerHTML = `<p class="chart-empty">${escapeHtml(empty)}</p>`; return; }
  const tip = tooltip(chart);
  observe(chart, (width) => {
    chart.querySelector("svg")?.remove();
    const rowH = 30;
    const m = { top: 4, right: 52, bottom: 4, left: 78 };
    const height = m.top + m.bottom + rows.length * rowH;
    const pw = width - m.left - m.right;
    const max = Math.max(1, ...rows.map((r) => r.value));
    const svg = el("svg", { viewBox: `0 0 ${width} ${height}`, width, height });
    rows.forEach((r, i) => {
      const y = m.top + i * rowH;
      const w = (r.value / max) * pw;
      svg.appendChild(el("text", { x: m.left - 10, y: y + rowH / 2 + 4, "text-anchor": "end", class: "axis-label" }, r.label));
      svg.appendChild(el("rect", { x: m.left, y: y + 7, width: pw, height: rowH - 14, rx: 4, style: "fill:var(--lab-surface-3)" }));
      const bar = el("path", { d: hBarPath(m.left, y + 7, Math.max(w, r.value ? 3 : 0), rowH - 14), style: `fill:var(${color})`, class: "bar" });
      svg.appendChild(bar);
      svg.appendChild(el("text", { x: m.left + pw + 8, y: y + rowH / 2 + 4, class: "value-label" }, fmtNum(r.value)));
      const hit = el("rect", { x: 0, y, width, height: rowH, fill: "transparent" });
      hit.addEventListener("mouseenter", () => {
        chart.classList.add("is-hovering");
        bar.classList.add("is-hover");
        tip.show(`<strong>${escapeHtml(r.label)}</strong><span class="row"><i style="background:var(${color})"></i>${escapeHtml(seriesLabel)}: ${fmtNum(r.value)}</span>`, m.left + Math.max(w, 20) / 2, y + 6);
      });
      hit.addEventListener("mouseleave", () => { chart.classList.remove("is-hovering"); bar.classList.remove("is-hover"); tip.hide(); });
      svg.appendChild(hit);
    });
    chart.prepend(svg);
  });
}
