import { detection } from "../services/detection.js";
import { html, render, on, $ } from "../../lib/dom.js";
import { icon } from "../../lib/icons.js";
import { utcTime, relative } from "../../lib/format.js";
import { confirmDialog } from "../../lib/ui.js";
import { api } from "../../lib/api.js";
import { asyncPage, act } from "../components/page.js";
import { emptyState, sectionNotice } from "../components/widgets.js";

const KIND = { samples: "Sample findings", guardduty: "GuardDuty sample findings", ssm: "Runs on a drill instance", cloudtrail: "CloudTrail alarm" };

export function lab(root, ctx) {
  const state = { scenario: "sample-findings", types: new Set(["Backdoor:EC2/C&CActivity.B!DNS"]), instance: "" };
  let data = null;

  function draw(d) {
    data = d;
    const sc = d.scenarios.find((s) => s.id === state.scenario);
    const instances = d.instances.ok ? d.instances.data : [];
    if (!state.instance && instances.length) state.instance = instances[0].instance_id;
    render(root, html`
      <header class="page-top">
        <div><h1>Response drills</h1><p class="sub">Exercise detection, alarms and the playbook safely · every drill is recorded in the audit log</p></div>
      </header>
      <div class="lab-grid">
        <section class="panel">
          <div class="panel-head"><h2>Drills</h2><span class="meta">${d.scenarios.length}</span></div>
          <ul class="scenario-list">${d.scenarios.map((s) => html`<li><button type="button" class="scenario" data-scenario="${s.id}" aria-pressed="${s.id === state.scenario}">
            <span class="min0"><strong>${s.label}</strong><span class="small muted">${KIND[s.kind]}</span></span>${icon("chevron", 14)}
          </button></li>`)}</ul>
        </section>
        <section class="panel">
          <div class="panel-head"><h2>${sc.label}</h2><span class="meta">${KIND[sc.kind]}</span></div>
          <form class="panel-body sim-form" id="sim-form" novalidate>
            <div class="sim-expect">${icon("eye", 16)}<p>${sc.detail}</p></div>
            ${sc.id === "sample-findings" ? html`<fieldset class="type-list"><legend class="label">Finding types</legend>
              ${d.sample_types.map((t, i) => html`<label class="check" for="t-${i}"><input type="checkbox" id="t-${i}" data-type="${t}" ${state.types.has(t) ? "checked" : ""}><span class="mono-sm">${t}</span></label>`)}
            </fieldset>` : ""}
            ${sc.id === "c2-dns" ? (d.instances.ok ? (instances.length ? html`<div class="field"><label for="sim-target">Drill instance</label>
              <select class="select" id="sim-target">${instances.map((i) => html`<option value="${i.instance_id}" ${i.instance_id === state.instance ? "selected" : ""}>${i.instance_id} · ${i.name || "no name"}${i.quarantined ? " · isolated" : ""}</option>`)}</select>
              <p class="hint">Only running instances tagged ${d.drill_tag}=true are listed. The playbook will isolate the one you choose.</p></div>`
              : html`<div class="notice notice-info"><div><strong>No drill instance</strong><span>Launch a throw-away instance in an app subnet and tag it ${d.drill_tag}=true. It needs the SSM agent and the AmazonSSMManagedInstanceCore policy.</span></div></div>`) : sectionNotice(d.instances, "drill instances")) : ""}
            <div class="row-end">
              <button type="submit" class="btn btn-accent" ${sc.id === "c2-dns" && !instances.length ? "disabled" : ""}>${icon("play", 13)} Run drill</button>
            </div>
          </form>
        </section>
      </div>
      <section class="panel">
        <div class="panel-head"><h2>Drill history</h2><span class="meta">audit log</span></div>
        ${d.history.length ? html`<div class="table-wrap"><table class="table">
          <thead><tr><th>Time</th><th>Drill</th><th>Run by</th><th>Result</th></tr></thead>
          <tbody>${d.history.map((a) => html`<tr class="${a.outcome !== "success" ? "row-alert" : ""}"><td class="mono num">${utcTime(a.at)}<span class="sub-cell">${relative(a.at)}</span></td><td>${a.target}</td><td class="mono-sm">${a.actor}</td><td class="small">${a.detail}</td></tr>`)}</tbody>
        </table></div>` : html`<div class="panel-body">${emptyState("No drills yet", "Run one above to check that detection and response work end to end.", "play")}</div>`}
      </section>`);
  }

  const page = asyncPage(root, { load: () => api.get("/api/lab"), draw });
  const offs = [
    on(root, "click", "[data-scenario]", (_, b) => { state.scenario = b.dataset.scenario; draw(data); }),
    on(root, "change", "[data-type]", (e) => { if (e.target.checked) state.types.add(e.target.dataset.type); else state.types.delete(e.target.dataset.type); }),
    on(root, "change", "#sim-target", (e) => { state.instance = e.target.value; }),
    on(root, "submit", "#sim-form", async (e) => {
      e.preventDefault();
      const body = { scenario: state.scenario };
      if (state.scenario === "sample-findings") body.types = [...state.types];
      if (state.scenario === "c2-dns") {
        body.instance = state.instance;
        const ok = await confirmDialog({ title: "Run the C2 DNS drill?", body: html`<p>${detection().name} will report <span class="mono">${state.instance}</span> as compromised within ${detection().source === "detector" ? "about a minute" : "about 15 minutes"}, and the playbook will isolate it.</p>`, confirmLabel: "Run drill", tone: "danger" });
        if (!ok) return;
      }
      const result = await act($("button[type=submit]", e.target), () => api.post("/api/lab/run", body), { success: (r) => r.message, error: "The drill failed" });
      if (result) page.refresh();
    }),
  ];
  return () => { page.stop(); offs.forEach((o) => o()); };
}
