import { html, render, on, $ } from "../../lib/dom.js";
import { relative } from "../../lib/format.js";
import { api } from "../../lib/api.js";
import { emptyState, loading, pageError, sectionNotice } from "../components/widgets.js";

const TABS = [
  { id: "overview", label: "VPCs & routes" },
  { id: "groups", label: "Security groups" },
  { id: "nacls", label: "Network ACLs" },
  { id: "hybrid", label: "Hybrid connectivity" },
  { id: "instances", label: "Instances" },
];

export function network(root, ctx) {
  const state = { tab: ctx.state.networkTab || "overview", vpc: "all" };
  const cache = {};
  let alive = true;

  render(root, html`
    <header class="page-top">
      <div><h1>Network security</h1><p class="sub">Read live from Amazon EC2 in this region · refreshed every minute</p></div>
    </header>
    <div class="tabs" role="tablist" aria-label="Network views">
      ${TABS.map((t) => html`<button type="button" role="tab" id="tab-${t.id}" aria-selected="${t.id === state.tab}" aria-controls="net-panel" data-tab="${t.id}">${t.label}</button>`)}
    </div>
    <div id="net-panel" role="tabpanel" class="stack"></div>`);
  const panel = $("#net-panel", root);

  async function show(tab, force = false) {
    root.querySelectorAll("[data-tab]").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === tab)));
    if (!cache[tab] || force) {
      render(panel, loading());
      try {
        cache[tab] = await api.get(`/api/network?view=${tab}`);
      } catch (error) {
        if (alive && state.tab === tab && error.status !== 401) render(panel, pageError(error));
        return;
      }
    }
    if (!alive || state.tab !== tab) return;
    const result = cache[tab].result;
    if (!result.ok) { render(panel, sectionNotice(result, "network data")); return; }
    render(panel, VIEWS[tab](result.data));
  }

  const VIEWS = {
    overview(d) {
      return html`
        <section class="vpc-grid">${d.vpcs.map((v) => html`<article class="panel vpc">
          <header><div class="min0"><h2 class="mono-title">${v.name}</h2><span class="mono muted small vpc-id">${v.vpc_id}${v.default ? " · default VPC" : ""}</span></div><span class="cidr mono">${v.cidr}</span></header>
          <p class="muted small">${v.subnets.length} subnets · ${v.flow_logs ? html`<span class="ok-text">Flow Logs on</span>` : html`<span class="crit-text">Flow Logs off</span>`}</p>
          <ul class="subnets">${v.subnets.map((s) => html`<li class="${s.public_ip_on_launch ? "tier-public" : "tier-app"}"><span class="mono">${s.name}</span><span class="mono">${s.cidr}</span><span>${(s.az || "").slice(-2)}</span></li>`)}</ul>
        </article>`)}</section>
        ${d.peerings.length ? html`<section class="panel">
          <div class="panel-head"><h2>VPC peering</h2><span class="meta">${d.peerings.length} active</span></div>
          <ul class="kv-list panel-body">${d.peerings.map((p) => html`<li><span class="mono-sm">${p.requester}</span><span>↔</span><span class="mono-sm">${p.accepter}</span><span class="mono muted">${p.id}</span></li>`)}</ul>
        </section>` : ""}
        <section class="panel">
          <div class="panel-head"><h2>Route tables</h2><span class="meta">${d.route_tables.length} tables</span></div>
          <div class="table-wrap"><table class="table">
            <thead><tr><th>Route table</th><th>VPC</th><th>Routes</th></tr></thead>
            <tbody>${d.route_tables.map((rt) => html`<tr><td><strong class="mono-sm">${rt.name}</strong>${rt.main ? html` <span class="badge plain">Main</span>` : ""}<span class="sub-cell mono">${rt.route_table_id}</span></td><td class="mono-sm">${rt.vpc}</td><td>${rt.routes.map((x) => html`<span class="chip-static ${x.state === "blackhole" ? "chip-crit" : ""}">${x.destination} → ${x.target}</span>`)}</td></tr>`)}</tbody>
          </table></div>
        </section>`;
    },
    groups(groups) {
      const shown = groups.filter((g) => state.vpc === "all" || g.vpc === state.vpc);
      const risky = groups.flatMap((g) => [...g.inbound, ...g.outbound]).filter((r) => r.risk?.tone === "crit");
      const vpcs = [...new Set(groups.map((g) => g.vpc))];
      const rows = (g, dir) => {
        const list = g[dir];
        if (!list.length) return html`<tr><td colspan="4" class="muted small">${dir === "inbound" ? "No inbound rules: nothing can connect in" : "No outbound rules: nothing can leave"}</td></tr>`;
        return list.map((r) => html`<tr class="${r.risk?.tone === "crit" ? "row-alert" : ""}"><td class="mono-sm">${r.proto}</td><td class="mono-sm">${r.port}</td><td class="mono-sm">${r.peer}</td><td>${r.risk ? html`<span class="badge ${r.risk.tone}">${r.risk.text}</span> ` : ""}<span class="muted small">${r.note}</span></td></tr>`);
      };
      return html`
        <section class="panel"><div class="panel-body">
          <p class="${risky.length ? "crit-text" : "ok-text"}">${risky.length ? `${risky.length} inbound rule${risky.length > 1 ? "s" : ""} open a non-web port to the internet. They are highlighted below.` : "No security group opens a non-web port to the internet."}</p>
          <p class="muted small">Changes to security groups are caught by the SecurityGroupChanges CloudTrail alarm.</p>
        </div></section>
        <div class="toolbar"><label class="sr-only" for="g-vpc">VPC</label><select class="select select-sm" id="g-vpc"><option value="all">All VPCs</option>${vpcs.map((v) => html`<option value="${v}" ${state.vpc === v ? "selected" : ""}>${v}</option>`)}</select></div>
        <div class="sg-grid">${shown.map((g) => html`<article class="panel">
          <div class="panel-head"><div class="min0"><h2 class="mono-title">${g.name}</h2><span class="mono muted small">${g.sg_id} · ${g.vpc}</span></div><span class="meta">${g.attached} attached</span></div>
          <div class="panel-body"><p class="muted small">${g.description}</p></div>
          <div class="table-wrap"><table class="table table-dense">
            <thead><tr><th colspan="4">Inbound</th></tr><tr><th>Protocol</th><th>Port</th><th>Source</th><th>Note</th></tr></thead>
            <tbody>${rows(g, "inbound")}</tbody>
            <thead><tr><th colspan="4">Outbound</th></tr><tr><th>Protocol</th><th>Port</th><th>Destination</th><th>Note</th></tr></thead>
            <tbody>${rows(g, "outbound")}</tbody>
          </table></div>
        </article>`)}</div>`;
    },
    nacls(list) {
      return list.length ? list.map((n) => html`<section class="panel">
        <div class="panel-head"><div class="min0"><h2 class="mono-title">${n.name}</h2><span class="mono muted small">${n.nacl_id} · ${n.vpc}${n.default ? " · default" : ""}</span></div><span class="meta">${n.subnets.length} subnet${n.subnets.length === 1 ? "" : "s"}</span></div>
        <div class="panel-body"><p class="muted small">${n.subnets.join(", ") || "Not associated with any subnet"}</p></div>
        <div class="table-wrap"><table class="table table-dense">
          <thead><tr><th>Rule #</th><th>Direction</th><th>Protocol</th><th>Ports</th><th>Peer</th><th>Action</th></tr></thead>
          <tbody>${n.entries.map((e) => html`<tr><td class="mono-sm">${e.no}</td><td>${e.dir === "in" ? "Inbound" : "Outbound"}</td><td class="mono-sm">${e.proto}</td><td class="mono-sm">${e.ports}</td><td class="mono-sm">${e.peer}</td><td><span class="badge ${e.action === "allow" ? "ok" : "crit"}">${e.action === "allow" ? "Allow" : "Deny"}</span></td></tr>`)}</tbody>
        </table></div>
      </section>`) : emptyState("No network ACLs", "None found in this region.", "network");
    },
    hybrid(d) {
      return html`
        ${d.vpn.length ? d.vpn.map((v) => html`<section class="panel">
          <div class="panel-head"><h2>${v.name}</h2><span class="meta mono">${v.vpn_id}</span></div>
          <dl class="facts">
            <div><dt>Customer gateway</dt><dd class="mono-sm">${v.customer_gateway || "—"} · ${v.customer_gateway_id}</dd></div>
            <div><dt>Attached to</dt><dd class="mono-sm">${v.attached_to}</dd></div>
            <div><dt>Routing</dt><dd>${v.static_routes ? `Static · ${v.routes.join(", ") || "no routes"}` : "Dynamic (BGP)"}</dd></div>
            <div><dt>State</dt><dd>${v.state}</dd></div>
          </dl>
          <div class="table-wrap"><table class="table">
            <thead><tr><th>Tunnel outside IP</th><th>Status</th><th>Since</th><th>Detail</th></tr></thead>
            <tbody>${v.tunnels.map((t) => html`<tr><td class="mono-sm">${t.outside_ip}</td><td><span class="badge ${t.status === "UP" ? "ok" : "crit"}">${t.status}</span></td><td class="num">${t.since ? relative(t.since) : "—"}</td><td class="small">${t.detail || ""}</td></tr>`)}</tbody>
          </table></div>
        </section>`) : ""}
        ${d.ipsec_routers?.length ? html`<section class="panel">
          <div class="panel-head"><h2>IPsec VPN · strongSwan</h2><span class="meta">IKEv2 · AES-256 · SHA-256 · DH 14</span></div>
          <div class="panel-body"><p class="muted small">Self-managed site-to-site VPN between the on-premises router and the AWS-side gateway (AWS Site-to-Site VPN isn't available to this account).</p></div>
          <div class="table-wrap"><table class="table">
            <thead><tr><th>Gateway</th><th>VPC</th><th>Private IP</th><th>Public IP</th><th>State</th></tr></thead>
            <tbody>${d.ipsec_routers.map((g) => html`<tr><td><span class="res"><span class="mono">${g.instance_id}</span><span class="res-name">${g.name}</span></span></td><td class="mono-sm">${g.vpc}</td><td class="mono-sm">${g.private_ip || "—"}</td><td class="mono-sm">${g.public_ip || "—"}</td><td><span class="badge ${g.state === "running" ? "ok" : "warn"}">${g.state}</span></td></tr>`)}</tbody>
          </table></div>
        </section>` : ""}
        ${d.transit_gateways.length ? html`<section class="panel">
          <div class="panel-head"><h2>Transit Gateway route tables</h2><span class="meta mono">${d.transit_gateways.map((t) => t.name).join(", ")}</span></div>
          ${d.tgw_route_tables.length ? html`<div class="table-wrap"><table class="table">
            <thead><tr><th>Route table</th><th>Associated</th><th>Learns routes from</th></tr></thead>
            <tbody>${d.tgw_route_tables.map((rt) => html`<tr><td><strong class="mono-sm">${rt.name}</strong><span class="sub-cell mono">${rt.route_table_id}</span></td><td>${rt.associations.map((a) => html`<span class="chip-static">${a}</span>`)}</td><td>${rt.propagations.map((a) => html`<span class="chip-static">${a}</span>`)}</td></tr>`)}</tbody>
          </table></div>` : html`<div class="panel-body"><p class="muted">No Transit Gateway route tables.</p></div>`}
        </section>` : ""}
        ${d.peerings?.length ? html`<section class="panel">
          <div class="panel-head"><h2>VPC peering</h2><span class="meta">${d.peerings.length} connection${d.peerings.length === 1 ? "" : "s"}</span></div>
          <div class="table-wrap"><table class="table">
            <thead><tr><th>Connection</th><th>Requester</th><th>Accepter</th><th>Status</th></tr></thead>
            <tbody>${d.peerings.map((p) => html`<tr><td><span class="res"><span class="mono">${p.peering_id}</span><span class="res-name">${p.name}</span></span></td><td class="mono-sm">${p.requester}<span class="sub-cell">${p.requester_cidr || ""}</span></td><td class="mono-sm">${p.accepter}<span class="sub-cell">${p.accepter_cidr || ""}</span></td><td><span class="badge ${p.status === "active" ? "ok" : "warn"}">${p.status}</span></td></tr>`)}</tbody>
          </table></div>
        </section>` : ""}
        ${!d.vpn.length && !d.ipsec_routers?.length && !d.transit_gateways.length && !d.peerings?.length
          ? html`<section class="panel"><div class="panel-body">${emptyState("No hybrid connectivity", "No VPN, Transit Gateway or VPC peering in this region.", "network")}</div></section>` : ""}`;
    },
    instances(list) {
      return list.length ? html`<section class="panel"><div class="table-wrap"><table class="table">
        <thead><tr><th>Instance</th><th>VPC / subnet</th><th>Private IP</th><th>Security groups</th><th>IMDSv2</th><th>State</th></tr></thead>
        <tbody>${list.map((i) => html`<tr class="${i.quarantined ? "row-alert" : ""}">
          <td><span class="res"><span class="mono">${i.instance_id}</span><span class="res-name">${i.name || "no name"}${i.excluded ? " · excluded from auto-isolation" : ""}${i.drill ? " · drill instance" : ""}</span></span></td>
          <td class="mono-sm">${i.vpc}<span class="sub-cell">${i.subnet}</span></td>
          <td class="mono-sm">${i.private_ip || "—"}${i.public_ip ? html`<span class="sub-cell crit-text">public ${i.public_ip}</span>` : ""}</td>
          <td>${i.security_groups.map((g) => html`<span class="chip-static ${g === "quarantine-sg" ? "chip-crit" : ""}">${g}</span>`)}</td>
          <td>${i.imdsv2 ? html`<span class="badge ok">Required</span>` : html`<span class="badge warn">Optional</span>`}</td>
          <td><span class="badge ${i.quarantined ? "crit" : i.state === "running" ? "ok" : "plain"}">${i.quarantined ? "isolated" : i.state}</span></td>
        </tr>`)}</tbody></table></div></section>` : emptyState("No instances", "There are no EC2 instances in this region.", "server");
    },
  };

  show(state.tab);
  const timer = setInterval(() => { delete cache[state.tab]; }, 60000);
  const offs = [
    on(root, "click", "[data-tab]", (_, b) => { state.tab = b.dataset.tab; ctx.state.networkTab = state.tab; show(state.tab); }),
    on(root, "change", "#g-vpc", (e) => { state.vpc = e.target.value; show("groups"); }),
    on(root, "click", "[data-retry]", () => show(state.tab, true)),
  ];
  return () => { alive = false; clearInterval(timer); offs.forEach((o) => o()); };
}
