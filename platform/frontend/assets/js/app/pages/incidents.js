import { detection } from "../services/detection.js";
import { html, render, on, $ } from "../../lib/dom.js";
import { icon } from "../../lib/icons.js";
import { utcTime, utcDateTime, relative, duration } from "../../lib/format.js";
import { openDrawer, toast, confirmDialog } from "../../lib/ui.js";
import { api, qs } from "../../lib/api.js";
import { act } from "../components/page.js";
import { STATUS, TRANSITION_LABEL, RUNBOOKS, runbookById, runbookProgress } from "../services/incidents.js";
import { sevBadge, statusBadge, resourceLabel, incidentTimeline, emptyState, loading, pageError } from "../components/widgets.js";

const since = (a, b) => (a && b ? Date.parse(a) - Date.parse(b) : null);

export function incidents(root, ctx) {
  const filters = { scope: "active", q: "" };
  let alive = true;

  render(root, html`
    <header class="page-top">
      <div><h1>Incidents</h1><p class="sub">Opened automatically for EC2 findings at or above the response threshold · NIST SP 800-61 runbooks</p></div>
    </header>
    <div class="toolbar">
      <div class="seg" role="group" aria-label="Show">
        <button type="button" aria-pressed="true" data-scope="active">Active</button>
        <button type="button" aria-pressed="false" data-scope="closed">Closed</button>
        <button type="button" aria-pressed="false" data-scope="all">All</button>
      </div>
      <div class="input-icon grow"><label class="sr-only" for="inc-q">Search incidents</label>${icon("search", 15)}<input class="input input-sm" id="inc-q" placeholder="Search by incident, instance or finding type" autocomplete="off"></div>
    </div>
    <section class="panel" id="inc-table" aria-live="polite">${loading()}</section>`);
  const table = $("#inc-table", root);

  async function load(passive = false) {
    try {
      const data = await api.get(`/api/incidents${qs({ ...filters, passive: passive ? 1 : "" })}`);
      if (alive) draw(data.incidents);
    } catch (error) {
      if (alive && error.status !== 401) render(table, pageError(error));
    }
  }

  function draw(rows) {
    if (!rows.length) {
      render(table, emptyState(filters.scope === "active" ? "No active incidents" : "No incidents match",
        filters.scope === "active" ? "Every incident is resolved or closed." : "Try another search or view.", filters.scope === "active" ? "shield" : "search"));
      return;
    }
    render(table, html`<div class="table-wrap"><table class="table">
      <thead><tr><th>Incident</th><th>Finding</th><th>Severity</th><th>Instance</th><th>Status</th><th>Detected</th><th>Contained after</th></tr></thead>
      <tbody>${rows.map((i) => html`<tr class="clickable" tabindex="0" data-incident="${i.incident_id}">
        <td><strong class="mono">${i.incident_id}</strong>${i.is_sample ? html` <span class="badge plain">Drill</span>` : ""}</td>
        <td class="mono-sm">${i.finding_type}</td>
        <td>${sevBadge(i.severity)}</td>
        <td>${resourceLabel(i.resource_id, i.resource_name)}</td>
        <td>${statusBadge(i.status)}</td>
        <td class="num">${utcTime(i.detected_at, false)}<span class="sub-cell">${relative(i.detected_at)}</span></td>
        <td class="num">${duration(since(i.contained_at, i.detected_at))}</td>
      </tr>`)}</tbody></table></div>`);
  }

  let typing;
  const offs = [
    on(root, "click", "[data-scope]", (_, btn) => {
      filters.scope = btn.dataset.scope;
      root.querySelectorAll("[data-scope]").forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
      load();
    }),
    on(root, "input", "#inc-q", (e) => { clearTimeout(typing); typing = setTimeout(() => { filters.q = e.target.value.trim(); load(); }, 250); }),
    on(root, "click", "[data-incident]", (_, row) => openIncidentDrawer(row.dataset.incident, ctx, load)),
    on(root, "keydown", "[data-incident]", (e, row) => { if (e.key === "Enter") openIncidentDrawer(row.dataset.incident, ctx, load); }),
    on(root, "click", "[data-retry]", () => { render(table, loading()); load(); }),
  ];
  load();
  const timer = setInterval(() => load(true), 60000);
  return () => { alive = false; clearInterval(timer); offs.forEach((o) => o()); };
}

/** Incident detail drawer. */
export function openIncidentDrawer(incidentId, ctx, onChange) {
  openDrawer({
    title: incidentId,
    wide: true,
    content: async (body) => {
      let inc = null;
      let pending = null; // closing status waiting for a reason
      render(body, loading());
      try {
        inc = await api.get(`/api/incidents/${encodeURIComponent(incidentId)}`);
      } catch (error) {
        render(body, pageError(error));
        return;
      }

      function update(next) {
        inc = next;
        draw();
        onChange?.();
        ctx.refreshBadges?.();
      }

      function draw() {
        const scroll = body.scrollTop;
        const noteDraft = $("#note", body)?.value || "";
        const reasonDraft = $("#move-note", body)?.value || "";
        const rb = runbookById(inc.runbook.id);
        const p = runbookProgress(rb, inc.runbook.steps);
        const canRunbook = ctx.can("runbook.check");
        const f = inc.finding;
        render(body, html`
          <section class="inc-head">
            <div class="min0"><h3 class="mono-title">${inc.finding_type}</h3><p class="muted">${f.title}</p></div>
            <div class="badges">${sevBadge(inc.severity)}${statusBadge(inc.status)}${inc.is_sample ? html`<span class="badge plain">Drill</span>` : ""}</div>
          </section>
          <dl class="facts">
            <div><dt>Instance</dt><dd>${resourceLabel(inc.resource_id, inc.resource_name)}</dd></div>
            <div><dt>Detected</dt><dd class="num">${utcDateTime(inc.detected_at)}</dd></div>
            <div><dt>Time to detect</dt><dd class="num">${duration(since(inc.detected_at, f.first_seen_at))}</dd></div>
            <div><dt>Time to contain</dt><dd class="num">${duration(since(inc.contained_at, inc.detected_at))}</dd></div>
            ${inc.resolved_at ? html`<div><dt>Closed</dt><dd class="num">${utcDateTime(inc.resolved_at)}</dd></div>` : ""}
            ${inc.resolution_note ? html`<div class="span-all"><dt>Reason</dt><dd>${inc.resolution_note}</dd></div>` : ""}
            <div class="span-all"><dt>Finding ID (${detection().short})</dt><dd class="mono">${inc.finding_id}</dd></div>
          </dl>

          <section class="actions-bar">
            ${ctx.can("incident.transition") ? inc.transitions.map((to) => html`<button type="button" class="btn ${to === "resolved" ? "btn-accent" : "btn-quiet"} btn-sm" data-move="${to}" title="${TRANSITION_LABEL[to].hint || ""}">${TRANSITION_LABEL[to].label}</button>`) : ""}
            ${ctx.can("incident.rollback") && inc.rollback_available ? html`<button type="button" class="btn btn-quiet btn-sm" data-rollback>${icon("undo", 14)} Roll back isolation</button>` : ""}
            ${ctx.canOpen("investigation") && f.instance?.private_ip ? html`<button type="button" class="btn btn-ghost btn-sm" data-investigate="${f.instance.private_ip}">${icon("terminal", 14)} Flows for ${f.instance.private_ip}</button>` : ""}
          </section>

          ${pending ? html`<form class="inline-form" id="move-form" novalidate>
            <label for="move-note"><strong>${STATUS[pending].label}:</strong> ${pending === "false_positive" ? "why was this activity expected?" : "what was the root cause and the fix?"}</label>
            <textarea class="textarea" id="move-note" name="note" rows="3"></textarea>
            <p class="field-error" id="move-error"></p>
            <div class="row-end"><button type="button" class="btn btn-ghost btn-sm" data-cancel-move>Cancel</button><button type="submit" class="btn btn-accent btn-sm">Confirm</button></div>
          </form>` : ""}

          <section><h4 class="section-title">Timeline</h4>${incidentTimeline(inc)}</section>

          <section>
            <h4 class="section-title">Forensic snapshots</h4>
            ${inc.snapshots.length ? html`<ul class="kv-list">${inc.snapshots.map((s) => html`<li><span class="mono">${s.snapshot_id}</span><span class="num">${utcDateTime(s.created_at)}</span><span class="badge ${s.status === "completed" ? "ok" : s.status === "error" ? "crit" : "info"}">${s.status}</span></li>`)}</ul>` : html`<p class="muted small">No snapshot tagged with this finding yet.</p>`}
          </section>

          <section>
            <div class="section-row">
              <h4 class="section-title">Runbook · <span class="num">${p.done}/${p.total}</span></h4>
              ${canRunbook ? html`<label class="sr-only" for="rb-select">Runbook</label><select class="select select-sm" id="rb-select">${RUNBOOKS.map((x) => html`<option value="${x.id}" ${x.id === rb.id ? "selected" : ""}>${x.title}</option>`)}</select>` : html`<span class="muted small">${rb.title}</span>`}
            </div>
            <div class="runbook">
              ${rb.phases.map((ph) => html`<fieldset><legend>${ph.name}</legend>
                ${ph.steps.map((s) => html`<label class="check" for="rb-${s.id}"><input type="checkbox" id="rb-${s.id}" data-step="${s.id}" ${inc.runbook.steps[s.id] ? "checked" : ""} ${canRunbook ? "" : "disabled"}><span>${s.text}</span></label>`)}
              </fieldset>`)}
            </div>
          </section>

          ${ctx.can("incident.note") ? html`<section>
            <h4 class="section-title">Add a note</h4>
            <form id="note-form" class="note-form" novalidate>
              <label class="sr-only" for="note">Note</label>
              <textarea class="textarea" id="note" name="note" rows="2" placeholder="Findings, decisions, hand-over notes"></textarea>
              <div class="row-end"><button class="btn btn-quiet btn-sm" type="submit">Add note</button></div>
            </form>
          </section>` : ""}`);
        if ($("#note", body)) $("#note", body).value = noteDraft;
        if ($("#move-note", body)) $("#move-note", body).value = reasonDraft;
        body.scrollTop = scroll;
        if (pending && !reasonDraft) $("#move-note", body)?.focus();
      }
      draw();

      const base = `/api/incidents/${encodeURIComponent(incidentId)}`;
      on(body, "click", "[data-move]", (_, btn) => {
        const to = btn.dataset.move;
        if (to === "resolved" || to === "false_positive") { pending = to; draw(); return; }
        act(btn, async () => update(await api.post(`${base}/status`, { to })), { success: `${incidentId} → ${STATUS[to].label}` });
      });
      on(body, "click", "[data-cancel-move]", () => { pending = null; draw(); });
      on(body, "submit", "#move-form", async (event, form) => {
        event.preventDefault();
        const reason = form.note.value.trim();
        if (reason.length < 10) { $("#move-error", body).textContent = "Write at least a short sentence (10 characters or more)."; return; }
        const to = pending;
        const button = $("button[type=submit]", form);
        await act(button, async () => { pending = null; update(await api.post(`${base}/status`, { to, reason })); }, { success: `${incidentId} → ${STATUS[to].label}` });
      });
      on(body, "click", "[data-rollback]", async (_, btn) => {
        const ok = await confirmDialog({
          title: "Roll back this isolation?",
          body: html`<p>The original security groups from the IR-OriginalSGs tag go back on <span class="mono">${inc.resource_id}</span> and it can reach the network again. Only do this after confirming the instance is clean.</p>`,
          confirmLabel: "Roll back", tone: "danger",
        });
        if (ok) act(btn, async () => update(await api.post(`${base}/rollback`)), { success: "Isolation rolled back" });
      });
      on(body, "change", "[data-step]", (e) => {
        const box = e.target;
        api.post(`${base}/runbook`, { runbook: runbookById(inc.runbook.id).id, step: box.dataset.step, done: box.checked })
          .then((next) => { inc = next; draw(); })
          .catch((error) => { box.checked = !box.checked; toast("Couldn't save the step", { tone: "error", detail: error.message }); });
      });
      on(body, "change", "#rb-select", (e) => {
        api.post(`${base}/runbook`, { runbook: e.target.value }).then((next) => { inc = next; draw(); })
          .catch((error) => toast("Couldn't change the runbook", { tone: "error", detail: error.message }));
      });
      on(body, "submit", "#note-form", async (event, form) => {
        event.preventDefault();
        const text = form.note.value.trim();
        if (text.length < 2) return;
        const ok = await act($("button[type=submit]", form), async () => { update(await api.post(`${base}/notes`, { body: text })); return true; }, { success: "Note added" });
        if (ok) $("#note", body).value = "";
      });
      on(body, "click", "[data-investigate]", (_, b) => {
        ctx.state.query = { id: "ip-activity", params: { ip: b.dataset.investigate, hours: 24 } };
        body.closest(".overlay")?.querySelector("[data-close]")?.click();
        ctx.go("investigation");
      });
    },
  });
}
