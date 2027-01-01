import { html, render, on, $ } from "../../lib/dom.js";
import { icon } from "../../lib/icons.js";
import { utcDateTime, relative } from "../../lib/format.js";
import { api, qs } from "../../lib/api.js";
import { emptyState, loading, pageError } from "../components/widgets.js";

const OUTCOME_TONE = { success: "ok", failed: "warn", denied: "crit" };
const PAGE_SIZE = 100;

export function audit(root) {
  const state = { actor: "", action: "", outcome: "", q: "", offset: 0 };
  let alive = true;
  let meta = null;

  render(root, html`
    <header class="page-top">
      <div><h1>Audit log</h1><p class="sub">Every sign-in, denied access and change made on the platform · visible to admins only · times in UTC</p></div>
      <div class="top-actions"><a class="btn btn-quiet btn-sm" href="/api/audit/export" download>${icon("copy", 13)} Export CSV</a></div>
    </header>
    <section class="kpis" id="a-kpis" aria-label="Last 24 hours"></section>
    <div class="toolbar" id="a-tools"></div>
    <section class="panel" id="a-table" aria-live="polite">${loading()}</section>`);

  function tools() {
    render($("#a-tools", root), html`
      <label class="sr-only" for="a-actor">User</label>
      <select class="select select-sm" id="a-actor"><option value="">All users</option>${meta.actors.map((a) => html`<option value="${a}" ${a === state.actor ? "selected" : ""}>${a}</option>`)}</select>
      <label class="sr-only" for="a-action">Event</label>
      <select class="select select-sm" id="a-action"><option value="">All events</option>${Object.entries(meta.actions).map(([k, l]) => html`<option value="${k}" ${k === state.action ? "selected" : ""}>${l}</option>`)}</select>
      <div class="seg" role="group" aria-label="Outcome">${[["", "All"], ["success", "Success"], ["failed", "Failed"], ["denied", "Denied"]].map(([v, l]) => html`<button type="button" data-outcome="${v}" aria-pressed="${v === state.outcome}">${l}</button>`)}</div>
      <div class="input-icon grow"><label class="sr-only" for="a-q">Search</label>${icon("search", 15)}<input class="input input-sm" id="a-q" placeholder="Search user, target or detail" autocomplete="off" value="${state.q}"></div>`);
  }

  async function load(append = false) {
    try {
      const d = await api.get(`/api/audit${qs({ ...state, limit: PAGE_SIZE })}`);
      if (!alive) return;
      const firstLoad = !meta;
      meta = { actors: d.actors, actions: d.actions };
      if (firstLoad) tools();
      const s = d.stats;
      render($("#a-kpis", root), html`
        <div class="kpi"><span class="kpi-label">Events · 24 h</span><span class="kpi-value num">${s.events}</span><span class="kpi-note">${s.users} users</span></div>
        <div class="kpi ${s.failed_sign_ins ? "kpi-alert" : ""}"><span class="kpi-label">Failed sign-ins · 24 h</span><span class="kpi-value num">${s.failed_sign_ins}</span><span class="kpi-note">password and MFA</span></div>
        <div class="kpi ${s.denied ? "kpi-alert" : ""}"><span class="kpi-label">Access denied · 24 h</span><span class="kpi-value num">${s.denied}</span><span class="kpi-note">pages or actions outside a role</span></div>
        <div class="kpi"><span class="kpi-label">Changes · 24 h</span><span class="kpi-value num">${s.changes}</span><span class="kpi-note">users, settings, exclusions</span></div>`);
      const table = $("#a-table", root);
      if (!d.rows.length && !append) { render(table, emptyState("No events match", "Change the filters to see more.", "search")); return; }
      const rows = d.rows.map((a) => html`<tr class="${a.outcome === "denied" ? "row-alert" : ""}">
        <td class="mono num">${utcDateTime(a.at)}<span class="sub-cell">${relative(a.at)}</span></td>
        <td class="mono-sm">${a.actor}<span class="sub-cell">${a.ip || ""}</span></td>
        <td>${meta.actions[a.action] || a.action}</td>
        <td class="mono-sm break">${a.target}</td>
        <td><span class="badge ${OUTCOME_TONE[a.outcome] || "plain"}">${a.outcome}</span></td>
        <td class="small">${a.detail}</td>
      </tr>`);
      if (append) {
        const tbody = $("tbody", table);
        const holder = document.createElement("tbody");
        render(holder, html`${rows}`);
        tbody.append(...holder.children);
      } else {
        render(table, html`<div class="table-wrap"><table class="table">
          <thead><tr><th>Time</th><th>User</th><th>Event</th><th>Target</th><th>Outcome</th><th>Detail</th></tr></thead>
          <tbody>${rows}</tbody></table></div><div class="panel-body row-end" id="a-more"></div>`);
      }
      const shown = state.offset + d.rows.length;
      render($("#a-more", root), shown < d.total ? html`<span class="muted small">${shown} of ${d.total}</span><button type="button" class="btn btn-quiet btn-sm" data-more>Show more</button>` : html`<span class="muted small">${d.total} event${d.total === 1 ? "" : "s"}</span>`);
    } catch (error) {
      if (alive && error.status !== 401) render($("#a-table", root), pageError(error));
    }
  }

  const reset = () => { state.offset = 0; load(); };
  let typing;
  const offs = [
    on(root, "change", "#a-actor", (e) => { state.actor = e.target.value; reset(); }),
    on(root, "change", "#a-action", (e) => { state.action = e.target.value; reset(); }),
    on(root, "click", "[data-outcome]", (_, b) => { state.outcome = b.dataset.outcome; root.querySelectorAll("[data-outcome]").forEach((x) => x.setAttribute("aria-pressed", String(x === b))); reset(); }),
    on(root, "input", "#a-q", (e) => { clearTimeout(typing); typing = setTimeout(() => { state.q = e.target.value.trim(); reset(); }, 300); }),
    on(root, "click", "[data-more]", () => { state.offset += PAGE_SIZE; load(true); }),
    on(root, "click", "[data-retry]", () => reset()),
  ];
  load();
  return () => { alive = false; offs.forEach((o) => o()); };
}
