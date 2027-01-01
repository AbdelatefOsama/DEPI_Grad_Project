import { html, render } from "../../lib/dom.js";
import { number, utcTime, relative } from "../../lib/format.js";
import { api } from "../../lib/api.js";
import { asyncPage } from "../components/page.js";
import { wafChart, sectionNotice, emptyState } from "../components/widgets.js";

export function edge(root) {
  function draw(d) {
    const acl = d.acl.ok ? d.acl.data : null;
    const m = d.metrics.ok ? d.metrics.data : null;
    const samples = d.samples.ok ? d.samples.data : null;
    const cf = d.cloudfront.ok ? d.cloudfront.data : null;
    const total = m ? m.allowed + m.blocked : 0;
    render(root, html`
      <header class="page-top">
        <div><h1>Edge security</h1><p class="sub">${acl ? `AWS WAF web ACL ${acl.name}` : "AWS WAF"}${cf ? ` · CloudFront ${cf.id}` : ""} · metrics from CloudWatch</p></div>
      </header>
      ${!acl ? sectionNotice(d.acl, "Edge security") : ""}

      ${m ? html`<section class="kpis" aria-label="WAF figures">
        <div class="kpi"><span class="kpi-label">Requests · 24 h</span><span class="kpi-value num">${number(total)}</span><span class="kpi-note">${number(m.allowed)} allowed</span></div>
        <div class="kpi"><span class="kpi-label">Blocked · 24 h</span><span class="kpi-value num">${number(m.blocked)}</span><span class="kpi-note">${total ? ((m.blocked / total) * 100).toFixed(1) : "0.0"}% of all requests</span></div>
        <div class="kpi"><span class="kpi-label">Rules</span><span class="kpi-value num">${acl ? acl.rules.length : "—"}</span><span class="kpi-note">Default action: ${acl ? acl.default_action : "—"}</span></div>
        <div class="kpi"><span class="kpi-label">Distinct blocked IPs · 3 h</span><span class="kpi-value num">${samples ? samples.top_ips.length : "—"}</span><span class="kpi-note">from WAF sampled requests</span></div>
      </section>` : ""}

      <section class="panel">
        <div class="panel-head"><h2>Requests · last 24 hours</h2><div class="legend"><span><i class="lg-allowed"></i>Allowed</span><span><i class="lg-blocked"></i>Blocked</span></div></div>
        <div class="panel-body chart-body">${m ? wafChart(m.series) : sectionNotice(d.metrics, "WAF metrics")}</div>
      </section>

      ${acl ? html`<section class="panel">
        <div class="panel-head"><h2>Web ACL rules</h2><span class="meta">evaluated in priority order · ${acl.capacity ?? "—"} WCU</span></div>
        <div class="table-wrap"><table class="table">
          <thead><tr><th>Priority</th><th>Rule</th><th>Type</th><th>Action</th><th>Blocked · 24 h</th></tr></thead>
          <tbody>${acl.rules.map((r) => html`<tr>
            <td class="num">${r.priority}</td>
            <td><strong class="mono-sm">${r.name}</strong><span class="sub-cell mono">metric ${r.metric}</span></td>
            <td class="small">${r.kind}</td>
            <td><span class="badge ${/block/i.test(r.action) ? "crit" : "plain"}">${r.action}</span></td>
            <td class="num">${m ? number(m.by_rule[r.metric] || 0) : "—"}</td>
          </tr>`)}</tbody>
        </table></div>
      </section>` : ""}

      <section class="grid-2">
        <div class="panel">
          <div class="panel-head"><h2>Top blocked IP addresses</h2><span class="meta">last 3 hours</span></div>
          ${samples ? (samples.top_ips.length ? html`<div class="table-wrap"><table class="table">
            <thead><tr><th>IP address</th><th>Country</th><th>Sampled blocks</th><th>Main rule</th></tr></thead>
            <tbody>${samples.top_ips.map((i) => html`<tr><td class="mono-sm">${i.ip}</td><td>${i.country || "—"}</td><td class="num">${i.requests}</td><td class="mono-sm">${i.rule}</td></tr>`)}</tbody>
          </table></div>` : html`<div class="panel-body">${emptyState("Nothing blocked recently", "WAF blocked no sampled requests in the last 3 hours.", "shield")}</div>`) : html`<div class="panel-body">${sectionNotice(d.samples, "sampled requests")}</div>`}
        </div>
        <div class="panel">
          <div class="panel-head"><h2>CloudFront distribution</h2>${cf ? html`<span class="meta mono">${cf.id}</span>` : ""}</div>
          ${cf ? html`<dl class="facts">
            <div class="span-all"><dt>Domain</dt><dd class="mono-sm">${cf.domain}${cf.aliases.length ? ` · ${cf.aliases.join(", ")}` : ""}</dd></div>
            <div><dt>Viewer protocol</dt><dd class="mono-sm">${cf.viewer_policy}</dd></div>
            <div><dt>Minimum TLS</dt><dd class="mono-sm">${cf.min_tls}</dd></div>
            <div><dt>Web ACL</dt><dd class="mono-sm ${cf.web_acl ? "" : "crit-text"}">${cf.web_acl || "None attached"}</dd></div>
            <div><dt>Access logging</dt><dd>${cf.logging ? "On" : "Off"}</dd></div>
            <div><dt>Status</dt><dd>${cf.status}</dd></div>
            <div><dt>HTTP version</dt><dd class="mono-sm">${cf.http_version}</dd></div>
          </dl>
          <ul class="kv-list">${cf.origins.map((o) => html`<li><span class="mono-sm">${o.id}</span><span class="small">${o.access}</span></li>`)}</ul>` : html`<div class="panel-body">${sectionNotice(d.cloudfront, "CloudFront")}</div>`}
        </div>
      </section>

      <section class="panel">
        <div class="panel-head"><h2>Sampled blocked requests</h2><span class="meta">last 3 hours · WAF keeps samples for 3 hours</span></div>
        ${samples ? (samples.samples.length ? html`<div class="table-wrap"><table class="table">
          <thead><tr><th>Time</th><th>Source</th><th>Request</th><th>Blocked by</th></tr></thead>
          <tbody>${samples.samples.map((s) => html`<tr>
            <td class="mono num">${utcTime(s.at)}<span class="sub-cell">${relative(s.at)}</span></td>
            <td class="mono-sm">${s.ip}<span class="sub-cell">${s.country || ""}</span></td>
            <td class="mono-sm break">${s.method} ${s.uri}</td>
            <td class="mono-sm">${s.rule}${s.inner_rule ? html`<span class="sub-cell">${s.inner_rule}</span>` : ""}</td>
          </tr>`)}</tbody>
        </table></div>` : html`<div class="panel-body"><p class="muted">No blocked requests were sampled in the last 3 hours.</p></div>`) : html`<div class="panel-body">${sectionNotice(d.samples, "sampled requests")}</div>`}
      </section>`);
  }
  const page = asyncPage(root, { load: (auto) => api.get(`/api/edge${auto ? "?passive=1" : ""}`), draw, interval: 60000 });
  return () => page.stop();
}
