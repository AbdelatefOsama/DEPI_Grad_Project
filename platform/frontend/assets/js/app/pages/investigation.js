import { html, render, on, $ } from "../../lib/dom.js";
import { icon } from "../../lib/icons.js";
import { number, bytes, duration } from "../../lib/format.js";
import { copyText } from "../../lib/ui.js";
import { api } from "../../lib/api.js";
import { asyncPage } from "../components/page.js";
import { emptyState, sectionNotice } from "../components/widgets.js";

const HOUR_LABEL = { 1: "Last hour", 6: "Last 6 hours", 24: "Last 24 hours", 72: "Last 3 days", 168: "Last 7 days" };
const SOURCE_LABEL = { flow: "VPC Flow Logs", trail: "CloudTrail" };

export function investigation(root, ctx) {
  const preset = ctx.state.query;
  ctx.state.query = null;
  const state = { id: preset?.id || "rejected-traffic", params: { hours: 24, ip: "", instance: "", ...(preset?.params || {}) }, run: null, result: null, error: null, sql: "" };
  let catalogue = null;
  let poll = null;

  function draw(cat) {
    catalogue = cat;
    if (!cat.configured) {
      render(root, html`<header class="page-top"><div><h1>Log investigation</h1></div></header>
        ${sectionNotice({ ok: false, kind: "not_configured", message: "Set NT_ATHENA_DATABASE, NT_ATHENA_FLOW_TABLE and NT_ATHENA_TRAIL_TABLE in /etc/niletech/platform.env, then restart the service. docs/configuration.md explains how to create the Athena tables." }, "Log investigation")}`);
      return;
    }
    render(root, html`
      <header class="page-top">
        <div><h1>Log investigation</h1><p class="sub">Amazon Athena · database ${cat.database} · workgroup ${cat.workgroup} · saved queries only</p></div>
      </header>
      <div class="logs-grid">
        <nav class="query-list panel" aria-label="Saved queries">
          <p class="eyebrow">Saved queries</p>
          ${cat.queries.map((q) => html`<button type="button" class="query-item" data-query="${q.id}" aria-pressed="${q.id === state.id}"><strong>${q.title}</strong><span class="mono">${SOURCE_LABEL[q.source]}</span></button>`)}
        </nav>
        <div class="query-main min0">
          <section class="panel" id="q-editor"></section>
          <section class="panel" id="q-results" aria-live="polite"></section>
        </div>
      </div>`);
    drawEditor();
    drawResults();
  }

  const query = () => catalogue.queries.find((q) => q.id === state.id);

  function drawEditor() {
    const q = query();
    const running = state.run && !state.result && !state.error;
    render($("#q-editor", root), html`
      <div class="panel-head"><h2>${q.title}</h2><span class="meta">${SOURCE_LABEL[q.source]} · table ${q.source === "flow" ? catalogue.flow_table : catalogue.trail_table}</span></div>
      <div class="panel-body editor-body">
        <p class="muted">${q.description}</p>
        <form class="params" id="q-form" novalidate>
          <div class="field"><label for="q-hours">Time range</label><select class="select select-sm" id="q-hours" name="hours">${catalogue.hours.map((h) => html`<option value="${h}" ${Number(state.params.hours) === h ? "selected" : ""}>${HOUR_LABEL[h] || `${h} h`}</option>`)}</select></div>
          ${q.params.includes("ip") ? html`<div class="field grow"><label for="q-ip">IP address</label><input class="input input-sm mono" id="q-ip" name="ip" placeholder="10.10.11.25" value="${state.params.ip}" autocomplete="off"><p class="field-error"></p></div>` : ""}
          ${q.params.includes("instance") ? html`<div class="field grow"><label for="q-instance">Instance ID</label><input class="input input-sm mono" id="q-instance" name="instance" placeholder="i-0a7c3e91f2d4b6058" value="${state.params.instance}" autocomplete="off"><p class="field-error"></p></div>` : ""}
          ${ctx.can("query.run") ? html`<button type="submit" class="btn btn-accent btn-sm" ${running ? "disabled" : ""}>${running ? html`<span class="spinner tiny"></span> Running` : html`${icon("play", 13)} Run query`}</button>` : ""}
        </form>
        ${state.sql ? html`<div class="code-wrap"><pre class="code sql" id="q-sql">${state.sql}</pre><button type="button" class="btn btn-quiet btn-sm copy-btn" data-copy-sql>${icon("copy", 13)} Copy SQL</button></div>` : ""}
      </div>`);
  }

  function drawResults() {
    const out = $("#q-results", root);
    if (!out) return;
    if (state.error) {
      render(out, html`<div class="state error"><div class="state-icon">${icon("alert", 20)}</div><h3>Query failed</h3><p>${state.error}</p></div>`);
      return;
    }
    if (!state.run) {
      render(out, emptyState("Run the query to see results", "Athena reads the logs in the central log bucket. You pay for the data each query scans, so pick the shortest time range that answers the question.", "terminal"));
      return;
    }
    if (!state.result || ["QUEUED", "RUNNING"].includes(state.result.state)) {
      render(out, html`<div class="panel-body"><div class="run-status"><span class="spinner"></span><span>${state.result?.state === "RUNNING" ? "Running in Athena…" : "Queued in Athena…"}</span></div></div>`);
      return;
    }
    const r = state.result;
    if (r.state !== "SUCCEEDED") {
      render(out, html`<div class="state error"><div class="state-icon">${icon("alert", 20)}</div><h3>Query ${r.state.toLowerCase()}</h3><p>${r.reason || "Athena didn't say why."}</p></div>`);
      return;
    }
    render(out, html`
      <div class="panel-head"><h2>Results</h2>
        <span class="meta num">${number(r.rows.length)}${r.truncated ? "+ (first 200)" : ""} rows · ${duration(r.runtime_ms)} · ${bytes(r.scanned_bytes)} scanned</span>
        <button type="button" class="btn btn-quiet btn-sm" data-copy-csv ${r.rows.length ? "" : "disabled"}>${icon("copy", 13)} Copy as CSV</button>
      </div>
      ${r.rows.length ? html`<div class="table-wrap result-table"><table class="table table-dense">
        <thead><tr>${r.columns.map((c) => html`<th class="mono">${c}</th>`)}</tr></thead>
        <tbody>${r.rows.map((row) => html`<tr>${row.map((v) => html`<td class="mono-sm ${v === "REJECT" ? "crit-text" : v === "ACCEPT" ? "ok-text" : ""}">${v ?? ""}</td>`)}</tr>`)}</tbody>
      </table></div>` : html`<div class="state compact"><p>No rows in this time range.</p></div>`}`);
  }

  async function run(form) {
    const values = { hours: Number(form.hours.value), ip: form.ip?.value.trim() || "", instance: form.instance?.value.trim() || "" };
    state.params = { ...state.params, ...values };
    const q = query();
    const errors = {};
    if (q.params.includes("ip") && !/^(\d{1,3}\.){3}\d{1,3}$/.test(values.ip)) errors.ip = "Enter an IPv4 address such as 10.10.11.25.";
    if (q.params.includes("instance") && !/^i-[0-9a-f]{8,17}$/.test(values.instance)) errors.instance = "Enter an instance ID such as i-0a7c3e91f2d4b6058.";
    form.querySelectorAll(".field").forEach((f) => f.classList.remove("has-error"));
    if (Object.keys(errors).length) {
      Object.entries(errors).forEach(([k, msg]) => { const field = form.elements[k].closest(".field"); field.classList.add("has-error"); $(".field-error", field).textContent = msg; });
      return;
    }
    clearTimeout(poll);
    state.result = null;
    state.error = null;
    try {
      const params = { hours: values.hours };
      if (q.params.includes("ip")) params.ip = values.ip;
      if (q.params.includes("instance")) params.instance = values.instance;
      const started = await api.post("/api/investigation/run", { query: q.id, params });
      state.run = started.execution_id;
      state.sql = started.sql;
    } catch (error) {
      state.error = error.message;
      state.run = "failed";
    }
    drawEditor();
    drawResults();
    if (!state.error) check(state.run);
  }

  async function check(executionId) {
    try {
      const result = await api.get(`/api/investigation/run/${executionId}`);
      if (state.run !== executionId) return;
      state.result = result;
      if (["QUEUED", "RUNNING"].includes(result.state)) poll = setTimeout(() => check(executionId), 1500);
    } catch (error) {
      if (state.run !== executionId) return;
      state.error = error.message;
    }
    drawEditor();
    drawResults();
  }

  const page = asyncPage(root, { load: () => api.get("/api/investigation"), draw });
  const offs = [
    on(root, "click", "[data-query]", (_, b) => {
      state.id = b.dataset.query;
      state.run = state.result = state.error = null;
      state.sql = "";
      clearTimeout(poll);
      root.querySelectorAll("[data-query]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      drawEditor();
      drawResults();
    }),
    on(root, "submit", "#q-form", (e) => { e.preventDefault(); run(e.target); }),
    on(root, "click", "[data-copy-sql]", (_, b) => copyText(state.sql, $("#q-sql", root) || b)),
    on(root, "click", "[data-copy-csv]", (_, b) => {
      const r = state.result;
      const esc = (v) => { const s = String(v ?? ""); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
      copyText([r.columns, ...r.rows].map((row) => row.map(esc).join(",")).join("\n"), b);
    }),
  ];
  return () => { page.stop(); clearTimeout(poll); offs.forEach((o) => o()); };
}
