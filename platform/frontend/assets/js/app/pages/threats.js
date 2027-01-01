import { detection } from "../services/detection.js";
import { html, render, on, $ } from "../../lib/dom.js";
import { icon } from "../../lib/icons.js";
import { utcDateTime, utcTime, relative, duration } from "../../lib/format.js";
import { openDrawer } from "../../lib/ui.js";
import { api, qs } from "../../lib/api.js";
import { act } from "../components/page.js";
import { sevBadge, statusBadge, resourceLabel, emptyState, loading, pageError, sectionNotice } from "../components/widgets.js";

export function threats(root, ctx) {
  const filters = { severity: "all", status: "active", q: "" };
  let data = null;
  let alive = true;

  render(root, html`
    <header class="page-top">
      <div><h1>Threats</h1><p class="sub">${detection().name} findings, synced every minute · times in UTC</p></div>
      <div class="top-actions"><span class="pill-status" id="sync-state"></span><button type="button" class="btn btn-quiet btn-sm" data-sync>${icon("refresh", 14)} Sync now</button></div>
    </header>
    <div class="toolbar">
      <div class="seg" role="group" aria-label="Status">
        <button type="button" aria-pressed="true" data-status="active">Active</button>
        <button type="button" aria-pressed="false" data-status="archived">Archived</button>
        <button type="button" aria-pressed="false" data-status="all">All</button>
      </div>
      <label class="sr-only" for="f-band">Severity</label>
      <select class="select select-sm" id="f-band">
        <option value="all">All severities</option><option value="high">High and critical (7.0+)</option><option value="medium">Medium (4.0–6.9)</option><option value="low">Low (below 4.0)</option>
      </select>
      <div class="input-icon grow"><label class="sr-only" for="f-q">Search findings</label>${icon("search", 15)}<input class="input input-sm" id="f-q" placeholder="Search type, title or resource" autocomplete="off"></div>
    </div>
    <section class="panel" id="f-table" aria-live="polite">${loading()}</section>`);

  const table = $("#f-table", root);

  async function load(passive = false) {
    try {
      const next = await api.get(`/api/threats${qs({ ...filters, passive: passive ? 1 : "" })}`);
      if (!alive) return;
      data = next;
      draw();
    } catch (error) {
      if (alive && error.status !== 401) render(table, pageError(error));
    }
  }

  function draw() {
    const sync = $("#sync-state", root);
    render(sync, data.sync.error ? html`<span class="live live-crit"></span>Sync failing` : data.sync.last ? html`<span class="live"></span>Synced ${relative(data.sync.last)}` : "Waiting for the first sync");
    sync.title = data.sync.error || "";
    const rows = data.findings;
    if (!rows.length) {
      render(table, emptyState("No findings match", filters.status === "active" && filters.severity === "all" && !filters.q ? `${detection().name} has no active findings. That's good news.` : "Change the filters to see other findings.", "radar"));
      return;
    }
    render(table, html`<div class="table-wrap"><table class="table">
      <thead><tr><th>Last seen</th><th>Finding type</th><th>Severity</th><th>Resource</th><th>Events</th><th>Automated response</th></tr></thead>
      <tbody>${rows.map((f) => html`<tr class="clickable" tabindex="0" data-finding="${f.finding_id}">
        <td class="num mono">${utcTime(f.last_seen_at)}<span class="sub-cell">${relative(f.last_seen_at)}</span></td>
        <td><strong class="mono-sm">${f.finding_type}</strong>${f.is_sample ? html` <span class="badge plain">Sample</span>` : ""}${f.status === "archived" ? html` <span class="badge plain">Archived</span>` : ""}<span class="sub-cell">${f.title}</span></td>
        <td>${sevBadge(f.severity)}</td>
        <td>${resourceLabel(f.resource_id, f.resource_name)}</td>
        <td class="num">${f.event_count}</td>
        <td>${f.incident_id ? html`<span class="mono">${f.incident_id}</span> ${statusBadge(f.incident_status)}` : html`<span class="muted small">${f.resource_type !== "Instance" ? "Not an EC2 instance" : f.severity < data.threshold ? `Below ${Number(data.threshold).toFixed(1)} · analyst review` : "Archived before response"}</span>`}</td>
      </tr>`)}</tbody></table></div>`);
  }

  let typing;
  const offs = [
    on(root, "click", "[data-status]", (_, btn) => {
      filters.status = btn.dataset.status;
      root.querySelectorAll("[data-status]").forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
      load();
    }),
    on(root, "change", "#f-band", (e) => { filters.severity = e.target.value; load(); }),
    on(root, "input", "#f-q", (e) => { clearTimeout(typing); typing = setTimeout(() => { filters.q = e.target.value.trim(); load(); }, 250); }),
    on(root, "click", "[data-finding]", (_, row) => openFindingDrawer(row.dataset.finding, ctx, load)),
    on(root, "keydown", "[data-finding]", (e, row) => { if (e.key === "Enter") openFindingDrawer(row.dataset.finding, ctx, load); }),
    on(root, "click", "[data-retry]", () => { render(table, loading()); load(); }),
    on(root, "click", "[data-sync]", (_, btn) => act(btn, async () => {
      const result = await api.post("/api/threats/sync");
      await load();
      return result;
    }, { success: (r) => (r.created ? `Sync done · ${r.created} new incident${r.created > 1 ? "s" : ""}` : "Sync done"), error: "Sync failed" })),
  ];
  load();
  const timer = setInterval(() => load(true), 60000);
  return () => { alive = false; clearInterval(timer); offs.forEach((o) => o()); };
}

const EVIDENCE_LABEL = {
  dns_domain: "Domain queried", dns_protocol: "DNS protocol", direction: "Connection", protocol: "Protocol",
  remote_ip: "Remote IP", remote_country: "Remote country", remote_org: "Remote organisation", remote_port: "Remote port",
  local_port: "Local port", blocked: "Blocked", probed_ports: "Ports probed", probe_sources: "Probe sources",
  api: "API called", service_name: "AWS service", caller_ip: "Caller IP",
};

export function openFindingDrawer(findingId, ctx, onChange) {
  openDrawer({
    title: "Finding",
    wide: true,
    content: async (body) => {
      render(body, loading());
      let f;
      try {
        f = await api.get(`/api/threats/${encodeURIComponent(findingId)}`);
      } catch (error) {
        render(body, pageError(error));
        return;
      }
      const draw = () => {
        const rule = f.rule;
        const inst = f.instance;
        const matched = rule.ok && rule.data.threshold != null && f.resource_type === "Instance" && f.severity >= rule.data.threshold;
        render(body, html`
          <section class="inc-head">
            <div class="min0"><h3 class="mono-title">${f.finding_type}</h3><p class="muted">${f.title}</p></div>
            <div class="badges">${sevBadge(f.severity)}${f.is_sample ? html`<span class="badge plain">Sample</span>` : ""}${f.status === "archived" ? html`<span class="badge plain">Archived</span>` : html`<span class="badge warn">Active</span>`}</div>
          </section>
          <section class="actions-bar">
            ${f.incident && ctx.canOpen("incidents") ? html`<button type="button" class="btn btn-accent btn-sm" data-open-incident="${f.incident.incident_id}">Open ${f.incident.incident_id}</button>` : ""}
            ${ctx.can("finding.archive") ? html`<button type="button" class="btn btn-quiet btn-sm" data-archive>${f.status === "active" ? "Archive finding" : "Unarchive"}</button>` : ""}
            ${ctx.canOpen("investigation") && inst?.private_ip ? html`<button type="button" class="btn btn-ghost btn-sm" data-investigate="${inst.private_ip}">${icon("terminal", 14)} Flows for ${inst.private_ip}</button>` : ""}
          </section>
          <p>${f.description}</p>
          <dl class="facts">
            <div><dt>First seen</dt><dd class="mono-sm">${utcDateTime(f.first_seen_at)}</dd></div>
            <div><dt>Last seen</dt><dd class="mono-sm">${utcDateTime(f.last_seen_at)}</dd></div>
            <div><dt>Finding raised after</dt><dd>${duration(Date.parse(f.created_at) - Date.parse(f.first_seen_at))}</dd></div>
            <div><dt>Events</dt><dd class="num">${f.count}</dd></div>
            <div><dt>Resource</dt><dd class="mono-sm">${f.resource_id}</dd></div>
            <div><dt>Region</dt><dd class="mono-sm">${f.region}</dd></div>
          </dl>
          ${inst ? html`<section><h4 class="section-title">Instance</h4><dl class="facts">
            <div><dt>Name</dt><dd>${inst.name || "—"}</dd></div>
            <div><dt>Type</dt><dd class="mono-sm">${inst.type || "—"}</dd></div>
            <div><dt>Private IP</dt><dd class="mono-sm">${inst.private_ip || "—"}</dd></div>
            <div><dt>Security groups</dt><dd class="mono-sm">${inst.security_groups.join(", ") || "—"}</dd></div>
            <div><dt>VPC</dt><dd class="mono-sm">${inst.vpc_id || "—"}</dd></div>
            <div><dt>Subnet</dt><dd class="mono-sm">${inst.subnet_id || "—"}</dd></div>
          </dl></section>` : ""}
          ${Object.keys(f.evidence).length ? html`<section><h4 class="section-title">Evidence · ${f.action_type || "activity"}</h4><dl class="facts">${Object.entries(f.evidence).map(([k, v]) => html`<div><dt>${EVIDENCE_LABEL[k] || k}</dt><dd class="mono-sm">${Array.isArray(v) ? v.join(", ") : String(v)}</dd></div>`)}</dl></section>` : ""}
          <section>
            <h4 class="section-title">Automated response rule</h4>
            ${rule.ok ? html`<p class="${matched ? "" : "muted"}">${matched
              ? `Matched ${rule.data.name}: EC2 finding at or above ${Number(rule.data.threshold).toFixed(1)}. The rule is ${rule.data.state === "ENABLED" ? "enabled, so isolate-instance was invoked." : "DISABLED, so nothing ran automatically."}`
              : f.resource_type !== "Instance" ? "Not matched: the rule only acts on EC2 instances." : `Not matched: severity ${f.severity.toFixed(1)} is below ${Number(rule.data.threshold).toFixed(1)}. The finding waits for an analyst.`}</p>` : sectionNotice(rule, "the EventBridge rule")}
          </section>
          <p class="small"><a href="${f.console_url}" target="_blank" rel="noopener noreferrer">${detection().source === "detector" ? "Open the detector logs" : "Open in the GuardDuty console"} ↗</a></p>`);
      };
      draw();
      on(body, "click", "[data-open-incident]", (_, b) => ctx.openIncident(b.dataset.openIncident));
      on(body, "click", "[data-investigate]", (_, b) => {
        ctx.state.query = { id: "ip-activity", params: { ip: b.dataset.investigate, hours: 24 } };
        body.closest(".overlay")?.querySelector("[data-close]")?.click();
        ctx.go("investigation");
      });
      on(body, "click", "[data-archive]", (_, btn) => act(btn, async () => {
        const result = await api.post(`/api/threats/${encodeURIComponent(findingId)}/archive`, { archived: f.status === "active" });
        f.status = result.status;
        draw();
        onChange?.();
        return result;
      }, { success: (r) => (r.status === "archived" ? `Finding archived in ${detection().short}` : "Finding unarchived") }));
    },
  });
}

