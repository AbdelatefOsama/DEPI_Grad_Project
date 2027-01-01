import { detection } from "../services/detection.js";
import { html, render, on, $ } from "../../lib/dom.js";
import { relative } from "../../lib/format.js";
import { confirmDialog } from "../../lib/ui.js";
import { rules, validate } from "../../lib/validate.js";
import { api } from "../../lib/api.js";
import { asyncPage, act } from "../components/page.js";
import { sectionNotice } from "../components/widgets.js";

export function config(root) {
  let data = null;

  function draw(d) {
    data = d;
    const rule = d.rule.ok ? d.rule.data : null;
    const instances = d.instances.ok ? d.instances.data : [];
    const svc = d.service;
    render(root, html`
      <header class="page-top">
        <div><h1>Platform settings</h1><p class="sub">Changes to the response rule and alert recipients are made in AWS directly · every change is audited</p></div>
      </header>

      <section class="panel">
        <div class="panel-head"><h2>Automated response</h2><span class="meta">EventBridge rule ${rule ? rule.name : ""}</span></div>
        <div class="panel-body settings">
          ${rule ? html`
            <form class="setting" id="threshold-form">
              <div class="min0"><label for="threshold"><strong>Response threshold</strong></label><p class="muted small">${detection().short} findings on EC2 at or above this severity invoke the isolate-instance playbook. High severity starts at 7.0. Changing it updates the rule's event pattern.</p></div>
              <div class="range-row"><input type="range" id="threshold" name="threshold" min="4" max="9" step="0.5" value="${rule.threshold ?? 7}"><output class="num mono" for="threshold" id="threshold-out">${Number(rule.threshold ?? 7).toFixed(1)}</output><button type="submit" class="btn btn-quiet btn-sm">Save</button></div>
            </form>
            <div class="setting">
              <div class="min0"><label for="auto"><strong>Automatic response</strong></label><p class="muted small">Turns the EventBridge rule on or off. When off, findings still open incidents here and alarms still fire, but no instance is isolated automatically. Use only during maintenance windows.</p></div>
              <input type="checkbox" class="switch" role="switch" id="auto" ${rule.state === "ENABLED" ? "checked" : ""}>
            </div>` : sectionNotice(d.rule, "the EventBridge rule")}
        </div>
      </section>

      <section class="panel">
        <div class="panel-head"><h2>Sign-in policy</h2><span class="meta">MFA is always required</span></div>
        <div class="panel-body settings">
          <div class="setting">
            <div class="min0"><label for="idle"><strong>Sign out after inactivity</strong></label><p class="muted small">Sessions end after this many minutes without activity. Sessions never last longer than the limit set on the server (NT_SESSION_HOURS).</p></div>
            <select class="select select-sm" id="idle">${d.idle_options.map((m) => html`<option value="${m}" ${d.idle_minutes === m ? "selected" : ""}>${m} minutes</option>`)}</select>
          </div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head"><h2>Alert recipients</h2><span class="meta">SNS e-mail subscriptions on the alert topic</span></div>
        <div class="panel-body">
          ${d.recipients.ok ? html`
            <ul class="kv-list">${d.recipients.data.map((r) => html`<li><span class="mono">${r.endpoint}</span>${r.pending ? html`<span class="badge warn">Waiting for confirmation</span>` : html`<span class="badge ok">Confirmed</span>`}${r.subscription_arn ? html`<button type="button" class="btn btn-ghost btn-sm" data-remove="${r.subscription_arn}" data-email="${r.endpoint}">Remove</button>` : html`<span></span>`}</li>`)}</ul>
            <form class="inline-add" id="add-recipient" novalidate>
              <div class="field grow"><label class="sr-only" for="recipient">E-mail to add</label><input class="input input-sm" id="recipient" name="email" type="email" placeholder="team@niletech.example" autocomplete="off"><p class="field-error" id="recipient-error"></p></div>
              <button type="submit" class="btn btn-quiet btn-sm">Add</button>
            </form>
            <p class="muted small">AWS sends new addresses a confirmation e-mail; alerts reach them only after they confirm. Pending subscriptions can't be removed until confirmed or expired (3 days).</p>`
            : sectionNotice(d.recipients, "the alert topic")}
        </div>
      </section>

      <section class="panel">
        <div class="panel-head"><h2>Excluded from automatic isolation</h2><span class="meta">tag IR-Exclude=true · saved immediately</span></div>
        ${d.instances.ok ? html`<div class="table-wrap"><table class="table">
          <thead><tr><th>Instance</th><th>VPC</th><th>State</th><th>Isolation</th></tr></thead>
          <tbody>${instances.map((i) => html`<tr>
            <td><span class="res"><span class="mono">${i.instance_id}</span><span class="res-name">${i.name || "no name"}</span></span></td>
            <td class="mono-sm">${i.vpc}</td>
            <td><span class="badge ${i.quarantined ? "crit" : "plain"}">${i.quarantined ? "isolated" : i.state}</span></td>
            <td><button type="button" class="btn ${i.excluded ? "btn-quiet" : "btn-ghost"} btn-sm" data-exclude="${i.instance_id}" data-excluded="${i.excluded}">${i.excluded ? "Excluded · allow" : "Automatic · exclude"}</button></td>
          </tr>`)}</tbody>
        </table></div>` : html`<div class="panel-body">${sectionNotice(d.instances, "instances")}</div>`}
      </section>

      <section class="panel">
        <div class="panel-head"><h2>Service</h2></div>
        <dl class="facts">
          <div><dt>Version</dt><dd class="mono-sm">${svc.version}</dd></div>
          <div><dt>Database</dt><dd>${svc.database === "mysql" ? "MySQL (RDS)" : "SQLite on the instance"}</dd></div>
          <div><dt>Region</dt><dd class="mono-sm">${svc.region}</dd></div>
          <div><dt>${detection().short} sync</dt><dd>${svc.sync_error ? html`<span class="crit-text">${svc.sync_error}</span>` : svc.last_sync ? `every ${svc.sync_interval} s · last ${relative(svc.last_sync)}` : "waiting"}</dd></div>
        </dl>
      </section>`);
  }

  const page = asyncPage(root, { load: () => api.get("/api/config"), draw });
  const offs = [
    on(root, "input", "#threshold", (e) => { $("#threshold-out", root).textContent = Number(e.target.value).toFixed(1); }),
    on(root, "submit", "#threshold-form", async (e) => {
      e.preventDefault();
      const value = Number(e.target.threshold.value);
      const current = data.rule.data.threshold;
      if (value === current) return;
      if (value > current) {
        const ok = await confirmDialog({ title: "Raise the threshold?", body: html`<p>Findings between ${Number(current).toFixed(1)} and ${(value - 0.1).toFixed(1)} will no longer isolate instances automatically.</p>`, confirmLabel: `Set ${value.toFixed(1)}`, tone: "danger" });
        if (!ok) return;
      }
      await act($("button[type=submit]", e.target), () => api.put("/api/config/threshold", { threshold: value }), { success: `Response threshold set to ${value.toFixed(1)}` });
      page.refresh();
    }),
    on(root, "change", "#auto", async (e) => {
      const enabled = e.target.checked;
      if (!enabled) {
        const ok = await confirmDialog({ title: "Turn off automatic response?", body: html`<p>No instance will be isolated automatically until you turn it back on. Findings still open incidents and alarms still fire.</p>`, confirmLabel: "Turn off", tone: "danger" });
        if (!ok) { e.target.checked = true; return; }
      }
      const done = await act(e.target, () => api.put("/api/config/auto-isolation", { enabled }), { success: enabled ? "Automatic response is on" : "Automatic response is off" });
      if (!done) e.target.checked = !enabled;
      page.refresh();
    }),
    on(root, "change", "#idle", async (e) => {
      await act(e.target, () => api.put("/api/config/idle", { minutes: Number(e.target.value) }), { success: `Idle sign-out set to ${e.target.value} minutes` });
    }),
    on(root, "submit", "#add-recipient", async (e) => {
      e.preventDefault();
      const input = e.target.email;
      const value = input.value.trim().toLowerCase();
      const errors = validate({ value }, { value: [rules.required("an e-mail address"), rules.email()] });
      const field = input.closest(".field");
      if (errors.value) { field.classList.add("has-error"); $("#recipient-error", root).textContent = errors.value; return; }
      field.classList.remove("has-error");
      const done = await act($("button[type=submit]", e.target), () => api.post("/api/config/recipients", { email: value }), { success: `Confirmation e-mail sent to ${value}` });
      if (done) page.refresh();
    }),
    on(root, "click", "[data-remove]", async (_, b) => {
      const ok = await confirmDialog({ title: "Remove this recipient?", body: html`<p><span class="mono">${b.dataset.email}</span> will stop receiving security alerts.</p>`, confirmLabel: "Remove", tone: "danger" });
      if (!ok) return;
      await act(b, () => api.del("/api/config/recipients", { subscription_arn: b.dataset.remove }), { success: "Recipient removed" });
      page.refresh();
    }),
    on(root, "click", "[data-exclude]", async (_, b) => {
      const excluded = b.dataset.excluded !== "true";
      if (excluded) {
        const ok = await confirmDialog({ title: "Exclude from automatic isolation?", body: html`<p>High-severity findings on <span class="mono">${b.dataset.exclude}</span> will only notify the team. Someone must isolate it by hand if it is compromised.</p>`, confirmLabel: "Exclude", tone: "danger" });
        if (!ok) return;
      }
      await act(b, () => api.put("/api/config/exclude", { instance_id: b.dataset.exclude, excluded }), { success: excluded ? "Instance excluded" : "Automatic isolation allowed" });
      page.refresh();
    }),
  ];
  return () => { page.stop(); offs.forEach((o) => o()); };
}
