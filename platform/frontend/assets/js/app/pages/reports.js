import { html, render, on, $ } from "../../lib/dom.js";
import { icon } from "../../lib/icons.js";
import { utcDateTime } from "../../lib/format.js";
import { api, qs } from "../../lib/api.js";
import { loading, pageError } from "../components/widgets.js";

const PERIODS = [{ v: 1, l: "Last 24 hours" }, { v: 7, l: "Last 7 days" }, { v: 30, l: "Last 30 days" }, { v: 90, l: "Last 90 days" }];
const TYPES = [
  { id: "incidents", title: "Incident report", text: "Every incident in the period with detection and containment times and its outcome." },
  { id: "compliance", title: "Compliance report", text: "CIS AWS Foundations controls with evidence and remediation for failures." },
  { id: "operations", title: "Security operations summary", text: "Findings in the period, alarm activity and WAF blocks." },
];

export function reports(root, ctx) {
  const state = { type: "incidents", days: 7 };
  let alive = true;

  function frame() {
    render(root, html`
      <header class="page-top no-print">
        <div><h1>Reports</h1><p class="sub">Generated from the incident register and live AWS data · exports are recorded in the audit log</p></div>
      </header>
      <div class="report-types no-print">${TYPES.map((x) => html`<button type="button" class="scenario" data-type="${x.id}" aria-pressed="${x.id === state.type}"><span class="min0"><strong>${x.title}</strong><span class="small muted">${x.text}</span></span></button>`)}</div>
      <div class="toolbar no-print">
        ${state.type !== "compliance" ? html`<label class="sr-only" for="r-period">Period</label><select class="select select-sm" id="r-period">${PERIODS.map((p) => html`<option value="${p.v}" ${p.v === state.days ? "selected" : ""}>${p.l}</option>`)}</select>` : ""}
        <span class="grow"></span>
        <a class="btn btn-quiet btn-sm" id="r-csv" href="/api/reports/${state.type}${qs({ days: state.type === "compliance" ? "" : state.days, format: "csv" })}" download>${icon("copy", 13)} Download CSV</a>
        <button type="button" class="btn btn-accent btn-sm" data-print>${icon("book", 13)} Print or save as PDF</button>
      </div>
      <div id="r-body">${loading("Building the report…")}</div>`);
    load();
  }

  async function load() {
    const body = $("#r-body", root);
    try {
      const r = await api.get(`/api/reports/${state.type}${qs({ days: state.type === "compliance" ? "" : state.days })}`);
      if (!alive) return;
      render(body, html`<article class="panel report" aria-label="${r.title}">
        <div class="panel-body">
          <header class="report-head">
            <div><p class="eyebrow">NileTech Cloud Security</p><h2>${r.title}</h2><p class="muted small">${r.period_days ? PERIODS.find((p) => p.v === r.period_days)?.l : "Point in time"} · generated ${utcDateTime(r.generated_at)} by ${ctx.user.email}</p></div>
          </header>
          <dl class="report-summary">${r.summary.map(([k, v]) => html`<div><dt>${k}</dt><dd class="num">${v}</dd></div>`)}</dl>
        </div>
        ${r.rows.length ? html`<div class="table-wrap"><table class="table table-dense">
          <thead><tr>${r.head.map((h) => html`<th>${h}</th>`)}</tr></thead>
          <tbody>${r.rows.map((row) => html`<tr>${row.map((c) => html`<td class="small">${c}</td>`)}</tr>`)}</tbody>
        </table></div>` : html`<div class="panel-body"><p class="muted">Nothing in this period.</p></div>`}
      </article>`);
    } catch (error) {
      if (alive && error.status !== 401) render(body, pageError(error));
    }
  }

  frame();
  const offs = [
    on(root, "click", "[data-type]", (_, b) => { state.type = b.dataset.type; frame(); }),
    on(root, "change", "#r-period", (e) => { state.days = Number(e.target.value); frame(); }),
    on(root, "click", "[data-retry]", () => load()),
    on(root, "click", "[data-print]", () => window.print()),
  ];
  return () => { alive = false; offs.forEach((o) => o()); };
}
