import { html, render, on } from "../../lib/dom.js";
import { icon } from "../../lib/icons.js";
import { relative } from "../../lib/format.js";
import { api } from "../../lib/api.js";
import { asyncPage } from "../components/page.js";
import { sectionNotice } from "../components/widgets.js";

const RESULT = { pass: { label: "Pass", tone: "ok" }, fail: { label: "Fail", tone: "crit" }, error: { label: "Not checked", tone: "warn" } };

export function compliance(root) {
  const state = { filter: "all" };
  let last = null;

  function draw(d) {
    last = d;
    if (!d.ok) {
      render(root, html`<header class="page-top"><div><h1>Compliance</h1></div></header>${sectionNotice(d, "Compliance checks")}`);
      return;
    }
    const checks = d.data.checks;
    const s = d.summary;
    const sections = [...new Set(checks.map((c) => c.section))];
    const shown = checks.filter((c) => state.filter === "all" || c.status === state.filter);
    render(root, html`
      <header class="page-top">
        <div><h1>Compliance</h1><p class="sub">CIS AWS Foundations Benchmark v3.0 · ${s.total} controls · checked against the live account ${relative(d.data.checked_at)}</p></div>
        <div class="top-actions"><button type="button" class="btn btn-quiet btn-sm" data-refresh>${icon("refresh", 14)} Check again</button></div>
      </header>

      <section class="kpis kpis-6" aria-label="Compliance score">
        <div class="kpi ${s.fail ? "kpi-alert" : ""}"><span class="kpi-label">Score</span><span class="kpi-value num">${s.score == null ? "—" : `${s.score}%`}</span><span class="kpi-note">${s.pass} of ${s.pass + s.fail} checked controls pass${s.error ? ` · ${s.error} not checked` : ""}</span></div>
        ${sections.map((sec) => {
          const inSec = checks.filter((c) => c.section === sec);
          const p = inSec.filter((c) => c.status === "pass").length;
          return html`<div class="kpi"><span class="kpi-label">${sec}</span><span class="kpi-value num">${p}/${inSec.length}</span><span class="kpi-note">${p === inSec.length ? "All pass" : `${inSec.length - p} need attention`}</span></div>`;
        })}
      </section>

      <div class="toolbar">
        <div class="seg" role="group" aria-label="Show">
          ${[["all", "All"], ["fail", "Failing"], ["pass", "Passing"], ["error", "Not checked"]].map(([v, l]) => html`<button type="button" aria-pressed="${state.filter === v}" data-filter="${v}">${l}</button>`)}
        </div>
      </div>

      ${sections.map((sec) => {
        const rows = shown.filter((c) => c.section === sec);
        if (!rows.length) return "";
        return html`<section class="panel">
          <div class="panel-head"><h2>${sec}</h2><span class="meta">${rows.length} controls</span></div>
          <ul class="controls">${rows.map((c) => html`<li class="control control-${c.status}">
            <span class="badge ${RESULT[c.status].tone}">${RESULT[c.status].label}</span>
            <div class="min0">
              <strong><span class="mono">${c.id}</span> ${c.title}</strong>
              <span class="small muted">${c.evidence}</span>
              ${c.status !== "pass" ? html`<span class="small fix">Remediation: ${c.fix}</span>` : ""}
            </div>
          </li>`)}</ul>
        </section>`;
      })}`);
  }
  const page = asyncPage(root, { load: () => api.get("/api/compliance"), draw, loadingText: "Running the checks against AWS…" });
  const offs = [
    on(root, "click", "[data-filter]", (_, b) => { state.filter = b.dataset.filter; if (last) draw(last); }),
    on(root, "click", "[data-refresh]", async (_, b) => {
      b.disabled = true;
      try { draw(await api.get("/api/compliance?refresh=1")); } catch { b.disabled = false; }
    }),
  ];
  return () => { page.stop(); offs.forEach((o) => o()); };
}
