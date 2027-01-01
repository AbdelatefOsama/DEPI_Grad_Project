import { detection } from "../services/detection.js";
import { html, raw } from "../../lib/dom.js";
import { icon } from "../../lib/icons.js";
import { utcTime, isoAttr, number } from "../../lib/format.js";
import { STATUS } from "../services/incidents.js";

export function severityBand(sev) {
  if (sev >= 9) return { tone: "crit", label: "Critical" };
  if (sev >= 7) return { tone: "high", label: "High" };
  if (sev >= 4) return { tone: "warn", label: "Medium" };
  return { tone: "low", label: "Low" };
}

export function sevBadge(sev) {
  const b = severityBand(sev);
  return html`<span class="sev sev-${b.tone}"><span class="sev-bar" aria-hidden="true"></span>${b.label} <span class="num">${Number(sev).toFixed(1)}</span></span>`;
}

export function statusBadge(status) {
  const s = STATUS[status] || { label: status, tone: "plain" };
  return html`<span class="badge ${s.tone}">${s.label}</span>`;
}

export function resourceLabel(id, name) {
  return name && name !== id
    ? html`<span class="res"><span class="mono">${id}</span><span class="res-name">${name}</span></span>`
    : html`<span class="mono">${id}</span>`;
}

const ACTION_LABEL = {
  quarantine_sg: "Quarantine security group",
  deregister_target: "Removed from service",
  snapshot_ebs: "Forensic snapshot",
  tag_instance: "Tagged instance",
  notify: "Team notified",
  rollback: "Isolation rolled back",
  manual: "Update",
};

/** Incident timeline from the incident detail returned by the API. */
export function incidentTimeline(inc, { compact = false } = {}) {
  const f = inc.finding || {};
  const items = [
    f.first_seen_at && { at: f.first_seen_at, kind: "bad", title: "Suspicious activity first seen", text: f.title || f.finding_type },
    { at: inc.detected_at, kind: "warn", title: f.is_sample ? `${detection().short} sample finding (drill)` : `${detection().short} finding raised`, text: `${inc.finding_type} · severity ${Number(inc.severity).toFixed(1)}` },
    ...(inc.actions || []).map((a) => ({
      at: a.at,
      kind: a.type === "manual" || a.type === "rollback" ? "human" : a.type === "notify" ? "warn" : "done",
      title: a.type === "manual" ? (a.result.startsWith("Status ") ? "Status changed" : a.by === "platform" ? "Platform" : "Update") : ACTION_LABEL[a.type] || a.type,
      text: a.result,
      by: a.by,
    })),
    ...(compact ? [] : (inc.notes || []).map((n) => ({ at: n.created_at, kind: "human", title: "Note", text: n.body, by: n.author }))),
  ].filter(Boolean).sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  const shown = compact ? items.filter((i) => i.kind !== "human").slice(0, 6) : items;
  return html`<ol class="tl">${shown.map((i) => html`
    <li class="tl-${i.kind}">
      <span class="tl-dot" aria-hidden="true"></span>
      <time class="mono num" datetime="${isoAttr(i.at)}">${utcTime(i.at)}</time>
      <div><strong>${i.title}</strong><span>${i.text}</span>${i.by && !compact && !["lambda:isolate-instance", "platform"].includes(i.by) ? html`<em>${i.by}</em>` : ""}</div>
    </li>`)}</ol>`;
}

/** Stacked hourly bars for WAF allowed / blocked requests (series from /api/edge or /api/dashboard). */
export function wafChart(series) {
  if (!series?.length) return emptyState("No WAF data", "No requests were recorded in the last 24 hours.", "shield");
  const W = 720, H = 200, padL = 44, padB = 26, padT = 14;
  const peak = Math.max(1, ...series.map((h) => h.allowed + h.blocked));
  const nice = [1, 2, 2.5, 5, 10];
  const mag = 10 ** Math.floor(Math.log10(peak / 4));
  const step = (nice.find((n) => (n * mag) * 4 >= peak) || 10) * mag;
  const max = Math.ceil(peak / step) * step;
  const y = (v) => H - padB - (v / max) * (H - padB - padT);
  const bw = (W - padL) / series.length;
  let svg = "";
  for (let v = 0; v <= max + 1e-9; v += step) {
    svg += `<line x1="${padL}" x2="${W}" y1="${y(v)}" y2="${y(v)}" class="grid"/><text x="${padL - 8}" y="${y(v) + 4}" text-anchor="end" class="axis">${v >= 1000 ? `${+(v / 1000).toFixed(1)}k` : +v.toFixed(1)}</text>`;
  }
  series.forEach((h, i) => {
    const x = padL + i * bw + 2;
    const w = Math.max(1, bw - 4);
    svg += `<rect x="${x}" y="${y(h.allowed)}" width="${w}" height="${y(0) - y(h.allowed)}" rx="2" class="bar-allowed"><title>${utcTime(h.hour, false)} UTC · allowed ${number(h.allowed)}</title></rect>`;
    svg += `<rect x="${x}" y="${y(h.allowed + h.blocked)}" width="${w}" height="${y(h.allowed) - y(h.allowed + h.blocked)}" rx="2" class="bar-blocked"><title>${utcTime(h.hour, false)} UTC · blocked ${number(h.blocked)}</title></rect>`;
    if (i % 4 === 0) svg += `<text x="${x + w / 2}" y="${H - 8}" text-anchor="middle" class="axis">${utcTime(h.hour, false)}</text>`;
  });
  return raw(`<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="WAF requests per hour, allowed and blocked, last 24 hours">${svg}</svg>`);
}

export function emptyState(title, text, iconName = "check") {
  return html`<div class="state"><div class="state-icon">${icon(iconName, 20)}</div><h3>${title}</h3><p>${text}</p></div>`;
}

/** Message for a page section whose AWS call failed ({ok:false, kind, message}). */
export function sectionNotice(result, what = "this section") {
  if (!result || result.ok) return "";
  const title = result.kind === "not_configured" ? `${what} isn't set up yet`
    : result.kind === "denied" ? "Permission missing"
    : result.kind === "missing" ? "Not found in AWS"
    : `Couldn't load ${what}`;
  return html`<div class="notice notice-${result.kind === "not_configured" ? "info" : "warn"}">${icon(result.kind === "denied" ? "lock" : "eye", 15)}<div><strong>${title}</strong><span>${result.message}</span></div></div>`;
}

/** Loading placeholder for a page while its first request runs. */
export function loading(text = "Loading from AWS…") {
  return html`<div class="loading" role="status"><span class="spinner"></span><span>${text}</span></div>`;
}

/** Full-page error with a retry button (data-retry). */
export function pageError(error) {
  return html`<div class="state"><div class="state-icon">${icon("eye", 20)}</div><h3>Couldn't load this page</h3><p>${error.message}</p><button type="button" class="btn btn-quiet btn-sm" data-retry>Try again</button></div>`;
}
