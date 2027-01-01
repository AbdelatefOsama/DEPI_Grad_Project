import { detection } from "../services/detection.js";
import { html, render, on } from "../../lib/dom.js";
import { number, relative, utcTime, seconds } from "../../lib/format.js";
import { api } from "../../lib/api.js";
import { asyncPage } from "../components/page.js";
import { sevBadge, statusBadge, incidentTimeline, wafChart, resourceLabel, sectionNotice, emptyState } from "../components/widgets.js";

const TARGET_MTTD = 15 * 60;
const TARGET_MTTC = 2 * 60;

export function dashboard(root, ctx) {
  function tile(page, cls, body) {
    return ctx.canOpen(page)
      ? html`<button type="button" class="kpi ${cls}" data-go="${page}">${body}</button>`
      : html`<div class="kpi ${cls}">${body}</div>`;
  }
  const met = (v, t) => (v == null ? "" : v <= t ? html` · <b class="ok-text">met</b>` : html` · <b class="crit-text">missed</b>`);

  function draw(d) {
    const alarms = d.alarms?.ok ? d.alarms.data : null;
    const inAlarm = alarms ? alarms.filter((a) => a.state === "ALARM") : [];
    const waf = d.waf.ok ? d.waf.data : null;
    const inc = d.latest_incident;
    const healthy = d.health.ok ? d.health.data.filter((h) => h.tone === "ok").length : 0;
    render(root, html`
      <header class="page-top">
        <div>
          <h1>Security dashboard</h1>
          <p class="sub">${detection().short}, CloudTrail, VPC Flow Logs and AWS WAF · times in UTC</p>
        </div>
        <div class="top-actions">
          ${d.health.ok ? html`<span class="pill-status"><span class="live ${healthy === d.health.data.length ? "" : "live-warn"}"></span>${healthy} of ${d.health.data.length} sources healthy</span>` : ""}
          <span class="pill-status">${d.sync.error ? html`<span class="live live-crit"></span>${detection().short} sync failing` : d.sync.last ? html`<span class="live"></span>Synced ${relative(d.sync.last)}` : "Waiting for the first sync"}</span>
        </div>
      </header>
      ${d.sync.error ? html`<div class="notice notice-warn"><div><strong>${detection().short} sync failed</strong><span>${d.sync.error}</span></div></div>` : ""}

      <section class="kpis kpis-6" aria-label="Key figures">
        ${tile("incidents", d.incidents.active.length ? "kpi-alert" : "", html`<span class="kpi-label">Active incidents</span><span class="kpi-value num">${d.incidents.active.length}</span><span class="kpi-note">${d.incidents.active.length ? d.incidents.active.slice(0, 3).join(" · ") : "Nothing needs attention"}</span>`)}
        ${tile("threats", "", html`<span class="kpi-label">Active findings</span><span class="kpi-value num">${number(d.findings.active)}</span><span class="kpi-note">${d.findings.high} high or critical · response at ${Number(d.threshold).toFixed(1)}+</span>`)}
        ${alarms ? tile("alarms", inAlarm.length ? "kpi-alert" : "", html`<span class="kpi-label">Alarms in ALARM</span><span class="kpi-value num">${inAlarm.length}</span><span class="kpi-note">${inAlarm.length ? inAlarm.map((a) => a.name).join(" · ") : `All ${alarms.length} alarms OK`}</span>`) : ""}
        ${tile("edge", "", html`<span class="kpi-label">WAF blocked · 24 h</span><span class="kpi-value num">${waf ? number(waf.blocked) : "—"}</span><span class="kpi-note">${waf ? `${number(waf.allowed + waf.blocked)} requests in total` : "WAF not connected"}</span>`)}
        <div class="kpi"><span class="kpi-label">Mean time to detect</span><span class="kpi-value num">${seconds(d.metrics.mttd_seconds)}</span><span class="kpi-note">First event → finding · target 15 min${met(d.metrics.mttd_seconds, TARGET_MTTD)}</span></div>
        <div class="kpi"><span class="kpi-label">Mean time to contain</span><span class="kpi-value num">${seconds(d.metrics.mttc_seconds)}</span><span class="kpi-note">Finding → isolation · target 2 min${met(d.metrics.mttc_seconds, TARGET_MTTC)}</span></div>
      </section>

      <section class="grid-2">
        ${ctx.canOpen("incidents") ? html`<div class="panel">
          <div class="panel-head"><h2>Latest incident</h2>${inc ? html`<span class="meta mono">${inc.incident_id}</span>` : ""}</div>
          ${inc ? html`<div class="panel-body">
            <div class="inc-head">
              <div class="min0"><h3 class="mono-title">${inc.finding_type}</h3><p class="muted">${resourceLabel(inc.resource_id, inc.resource_name)}</p></div>
              <div class="badges">${sevBadge(inc.severity)}${statusBadge(inc.status)}</div>
            </div>
            ${incidentTimeline(inc, { compact: true })}
            <div class="inc-foot"><span class="muted small">Detected ${relative(inc.detected_at)}</span><button type="button" class="btn btn-accent btn-sm" data-incident="${inc.incident_id}">Open incident</button></div>
          </div>` : html`<div class="panel-body">${emptyState("No incidents yet", `Incidents open automatically when ${detection().name} reports a high-severity finding on an EC2 instance.`, "flag")}</div>`}
        </div>` : ""}
        <div class="panel">
          <div class="panel-head"><h2>Log sources and connectivity</h2><span class="meta">live from AWS</span></div>
          ${d.health.ok ? html`<ul class="health">${d.health.data.map((h) => html`<li><span class="dot dot-${h.tone}" aria-hidden="true"></span><div class="min0"><strong>${h.name}</strong><span>${h.detail}</span></div><em class="num">${h.value}</em></li>`)}</ul>` : html`<div class="panel-body">${sectionNotice(d.health, "health checks")}</div>`}
        </div>
        ${!ctx.canOpen("incidents") ? wafPanel(d) : ""}
      </section>

      ${ctx.canOpen("incidents") ? html`<section class="grid-2">
        ${wafPanel(d)}
        ${alarms ? html`<div class="panel">
          <div class="panel-head"><h2>Security alarms</h2>${ctx.canOpen("alarms") ? html`<button type="button" class="link-btn" data-go="alarms">View all</button>` : ""}</div>
          <ul class="alarm-list">${alarms.slice(0, 8).map((a) => html`<li>
            <div class="min0"><strong>${a.name}</strong><span>${a.state === "ALARM" ? `In ALARM since ${relative(a.updated_at)}` : a.last_alarm_at ? `Last in ALARM ${relative(a.last_alarm_at)}` : "No alarms in 24 h"}</span></div>
            <span class="state-tag ${a.state === "ALARM" ? "st-alarm" : a.state === "OK" ? "st-ok" : "st-insuf"}">${a.state === "INSUFFICIENT_DATA" ? "NO DATA" : a.state}</span>
          </li>`)}</ul>
        </div>` : d.quarantined ? html`<div class="panel">
          <div class="panel-head"><h2>Isolated instances</h2><span class="meta">tag Compromised=true</span></div>
          <div class="panel-body">${d.quarantined.ok ? (d.quarantined.data.length ? html`<ul class="kv-list">${d.quarantined.data.map((r) => html`<li>${resourceLabel(r.instance_id, r.name)}<span class="badge crit">Isolated</span></li>`)}</ul>` : html`<p class="muted">No instance is isolated.</p>`) : sectionNotice(d.quarantined, "isolated instances")}</div>
        </div>` : ""}
      </section>` : ""}

      ${d.recent_findings ? html`<section class="panel">
        <div class="panel-head"><h2>Recent findings</h2><button type="button" class="link-btn" data-go="threats">All findings</button></div>
        ${d.recent_findings.length ? html`<div class="table-wrap"><table class="table">
          <thead><tr><th>Last seen</th><th>Finding type</th><th>Severity</th><th>Resource</th><th>Response</th></tr></thead>
          <tbody>${d.recent_findings.map((f) => html`<tr class="clickable" tabindex="0" data-finding="${f.finding_id}">
            <td class="mono num">${utcTime(f.last_seen_at)}<span class="sub-cell">${relative(f.last_seen_at)}</span></td>
            <td><strong class="mono-sm">${f.finding_type}</strong>${f.is_sample ? html` <span class="badge plain">Sample</span>` : ""}</td>
            <td>${sevBadge(f.severity)}</td>
            <td>${resourceLabel(f.resource_id, f.resource_name)}</td>
            <td>${f.incident_id ? html`${statusBadge(f.incident_status)} <span class="mono sub-inline">${f.incident_id}</span>` : html`<span class="badge plain">Analyst review</span>`}</td>
          </tr>`)}</tbody>
        </table></div>` : html`<div class="panel-body">${emptyState("No findings", `${detection().name} hasn't reported anything in the last 30 days.`, "radar")}</div>`}
      </section>` : ""}`);
  }

  function wafPanel(d) {
    return html`<div class="panel">
      <div class="panel-head"><h2>WAF requests · last 24 hours</h2><div class="legend"><span><i class="lg-allowed"></i>Allowed</span><span><i class="lg-blocked"></i>Blocked</span></div></div>
      <div class="panel-body chart-body">${d.waf.ok ? wafChart(d.waf.data.series) : sectionNotice(d.waf, "WAF metrics")}</div>
    </div>`;
  }

  const page = asyncPage(root, { load: (auto) => api.get(`/api/dashboard${auto ? "?passive=1" : ""}`), draw, interval: 60000 });
  const offs = [
    on(root, "click", "[data-go]", (_, el) => ctx.go(el.dataset.go)),
    on(root, "click", "[data-incident]", (_, el) => ctx.openIncident(el.dataset.incident)),
    on(root, "click", "[data-finding]", (_, el) => ctx.openFinding(el.dataset.finding)),
    on(root, "keydown", "[data-finding]", (e, el) => { if (e.key === "Enter") ctx.openFinding(el.dataset.finding); }),
  ];
  return () => { page.stop(); offs.forEach((o) => o()); };
}
