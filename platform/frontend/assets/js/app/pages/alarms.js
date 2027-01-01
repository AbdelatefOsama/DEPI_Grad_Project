import { html, render } from "../../lib/dom.js";
import { relative, utcDateTime } from "../../lib/format.js";
import { api } from "../../lib/api.js";
import { asyncPage } from "../components/page.js";
import { emptyState, sectionNotice } from "../components/widgets.js";

const OPERATOR = {
  GreaterThanOrEqualToThreshold: "≥", GreaterThanThreshold: ">", LessThanThreshold: "<", LessThanOrEqualToThreshold: "≤",
};

export function alarms(root) {
  function draw(d) {
    const result = d.alarms;
    if (!result.ok) {
      render(root, html`<header class="page-top"><div><h1>Alarms</h1></div></header>${sectionNotice(result, "CloudWatch alarms")}`);
      return;
    }
    const list = result.data;
    const inAlarm = list.filter((a) => a.state === "ALARM").length;
    render(root, html`
      <header class="page-top">
        <div><h1>Alarms</h1><p class="sub">CloudWatch metric alarms in this region · CIS metric filters on CloudTrail and the response pipeline</p></div>
        <div class="top-actions"><span class="pill-status">${inAlarm ? html`<span class="live live-crit"></span>${inAlarm} in alarm` : html`<span class="live"></span>All alarms OK`}</span></div>
      </header>
      ${list.length ? html`<div class="alarm-grid">
        ${list.map((a) => html`<article class="panel alarm-card ${a.state === "ALARM" ? "is-alarm" : ""}">
          <header class="alarm-card-head">
            <div class="min0"><h2 class="mono-title">${a.name}</h2><p class="muted small">${a.description || "No description"}</p></div>
            <span class="state-tag ${a.state === "ALARM" ? "st-alarm" : a.state === "OK" ? "st-ok" : "st-insuf"}">${a.state === "INSUFFICIENT_DATA" ? "NO DATA" : a.state}</span>
          </header>
          <div class="alarm-stats">
            <div><span class="kpi-label">Times in ALARM · 24 h</span><strong class="num">${a.alarms_24h}</strong></div>
            <div><span class="kpi-label">State since</span><strong>${relative(a.updated_at)}</strong></div>
            <div><span class="kpi-label">Notifies</span><strong class="mono-sm">${a.actions.length ? a.actions.join(", ") : "nobody"}</strong></div>
          </div>
          <p class="small"><span class="mono-sm">${a.namespace} / ${a.metric}</span> · ${a.statistic || "—"} over ${a.period / 60} min ${OPERATOR[a.comparison] || a.comparison} ${a.threshold} · missing data: ${a.missing_data || "missing"}</p>
          ${a.state !== "OK" ? html`<p class="alarm-note">${a.reason}</p>` : ""}
          ${!a.actions.length || !a.actions_enabled ? html`<p class="small crit-text">This alarm sends no notification. Add the security-alerts topic as an alarm action.</p>` : ""}
          <p class="muted small">Updated ${utcDateTime(a.updated_at)}</p>
        </article>`)}
      </div>` : emptyState("No alarms", "There are no CloudWatch metric alarms in this region yet.", "bell")}`);
  }
  const page = asyncPage(root, { load: (auto) => api.get(`/api/alarms${auto ? "?passive=1" : ""}`), draw, interval: 30000 });
  return () => page.stop();
}
