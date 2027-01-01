import { detection } from "../services/detection.js";
import { html, render, on } from "../../lib/dom.js";
import { utcTime, relative, duration, number } from "../../lib/format.js";
import { api } from "../../lib/api.js";
import { asyncPage } from "../components/page.js";
import { resourceLabel, emptyState, sectionNotice } from "../components/widgets.js";

const STEPS = [
  { title: "Check exclusions", text: "Skip if the instance is already tagged Compromised=true. Notify only if it is tagged IR-Exclude=true." },
  { title: "Save original security groups", text: "Writes them to the IR-OriginalSGs tag so the isolation can be rolled back." },
  { title: "Attach quarantine-sg", text: "Replaces every security group with quarantine-sg, which has no inbound and no outbound rules." },
  { title: "Remove from service", text: "Detaches the instance from its Auto Scaling group (a replacement launches) or deregisters it from its target group." },
  { title: "Forensic snapshot", text: "Creates an encrypted EBS snapshot of every volume, tagged IR-Finding with the finding ID." },
  { title: "Tag the instance", text: "Compromised=true, IR-Finding and IR-IsolatedAt." },
  { title: "Notify the team", text: "Publishes to the security-alerts SNS topic." },
];

const ACTION_LABEL = { quarantine_sg: "Quarantine", deregister_target: "Remove from service", snapshot_ebs: "Snapshot", tag_instance: "Tag", notify: "Notify only", rollback: "Rollback" };

export function response(root, ctx) {
  function draw(d) {
    const rule = d.rule.ok ? d.rule.data : null;
    const fn = d.function.ok ? d.function.data : null;
    const m = d.metrics.ok ? d.metrics.data : null;
    const dlq = d.dlq.ok ? d.dlq.data : null;
    const excluded = d.excluded.ok ? d.excluded.data : [];
    const quarantined = d.quarantined.ok ? d.quarantined.data : [];
    render(root, html`
      <header class="page-top">
        <div><h1>Automated response</h1><p class="sub">${detection().short} → EventBridge → Lambda ${fn ? fn.name : "isolate-instance"} → quarantine, snapshot, notify</p></div>
        <div class="top-actions">${rule ? html`<span class="pill-status">${rule.state === "ENABLED" ? html`<span class="live"></span>Rule enabled · severity ${Number(rule.threshold).toFixed(1)}+` : html`<span class="live live-crit"></span>Rule disabled · nothing runs automatically`}</span>` : ""}</div>
      </header>

      <section class="kpis" aria-label="Playbook figures">
        <div class="kpi"><span class="kpi-label">Invocations · 24 h</span><span class="kpi-value num">${m ? number(m.invocations) : "—"}</span><span class="kpi-note">${m ? `${m.errors} failed · ${m.throttles} throttled` : "Lambda metrics unavailable"}</span></div>
        <div class="kpi"><span class="kpi-label">Average run time</span><span class="kpi-value num">${m ? duration(m.avg_duration_ms) : "—"}</span><span class="kpi-note">${fn ? `Timeout ${fn.timeout} s · ${fn.memory} MB` : "—"}</span></div>
        <div class="kpi ${dlq?.messages ? "kpi-alert" : ""}"><span class="kpi-label">Dead-letter queue</span><span class="kpi-value num">${dlq ? dlq.messages : "—"}</span><span class="kpi-note">${dlq ? (dlq.messages ? "Failed events: isolate those instances by hand" : `${dlq.name} · empty`) : "Queue not found"}</span></div>
        <div class="kpi ${quarantined.length ? "kpi-alert" : ""}"><span class="kpi-label">Isolated now</span><span class="kpi-value num">${quarantined.length}</span><span class="kpi-note">${excluded.length} instance${excluded.length === 1 ? "" : "s"} excluded (IR-Exclude)</span></div>
      </section>

      <section class="grid-2">
        <div class="panel">
          <div class="panel-head"><h2>EventBridge rule</h2>${rule ? html`<span class="meta mono">${rule.name}</span>` : ""}</div>
          <div class="panel-body">
            ${rule ? html`<pre class="code">${JSON.stringify(rule.pattern, null, 2)}</pre>
            <dl class="facts">
              ${rule.targets.map((t) => html`<div class="span-all"><dt>Target</dt><dd class="mono-sm">${t.arn.split(":").slice(-1)[0]}${t.retries != null ? ` · ${t.retries} retries` : ""}${t.dlq ? ` · DLQ ${t.dlq.split(":").pop()}` : " · no DLQ"}</dd></div>`)}
            </dl>` : sectionNotice(d.rule, "the EventBridge rule")}
            ${fn ? html`<dl class="facts">
              <div><dt>Runtime</dt><dd class="mono-sm">${fn.runtime}</dd></div>
              <div><dt>Execution role</dt><dd class="mono-sm">${fn.role}</dd></div>
              <div><dt>In a VPC</dt><dd>${fn.in_vpc ? "Yes" : "No"}</dd></div>
              <div><dt>Last deployed</dt><dd class="num">${relative(fn.last_modified)}</dd></div>
            </dl>` : sectionNotice(d.function, "the Lambda function")}
          </div>
        </div>
        <div class="panel">
          <div class="panel-head"><h2>Playbook steps</h2><span class="meta">what isolate-instance does</span></div>
          <ol class="steps">${STEPS.map((s, i) => html`<li><span class="step-no num">${i + 1}</span><div><strong>${s.title}</strong><span>${s.text}</span></div></li>`)}</ol>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head"><h2>Recent runs</h2><span class="meta">CloudWatch Logs /aws/lambda/${fn ? fn.name : "isolate-instance"} · 24 h</span></div>
        ${d.runs.ok ? (d.runs.data.length ? html`<div class="table-wrap"><table class="table">
          <thead><tr><th>Time</th><th>Request ID</th><th>Result</th><th>Duration</th><th>Memory used</th></tr></thead>
          <tbody>${d.runs.data.map((r) => html`<tr class="${r.error ? "row-alert" : ""}">
            <td class="mono num">${utcTime(r.at)}<span class="sub-cell">${relative(r.at)}</span></td>
            <td class="mono-sm">${r.request_id}</td>
            <td>${r.error ? html`<span class="badge crit">Error</span><span class="sub-cell mono">${r.error}</span>` : html`<span class="badge ok">Completed</span>`}</td>
            <td class="num">${duration(r.duration_ms)}</td>
            <td class="num">${r.memory_mb} MB</td>
          </tr>`)}</tbody></table></div>` : html`<div class="panel-body">${emptyState("No runs in 24 hours", "The playbook runs when a finding matches the rule.", "play")}</div>`) : html`<div class="panel-body">${sectionNotice(d.runs, "Lambda logs")}</div>`}
      </section>

      <section class="grid-2">
        <div class="panel">
          <div class="panel-head"><h2>Isolated instances</h2><span class="meta">tag Compromised=true</span></div>
          <div class="panel-body">${d.quarantined.ok ? (quarantined.length ? html`<ul class="kv-list">${quarantined.map((r) => html`<li>${resourceLabel(r.instance_id, r.name)}<span class="mono-sm">${r.security_groups.join(", ")}</span></li>`)}</ul>` : html`<p class="muted">No instance is isolated.</p>`) : sectionNotice(d.quarantined, "isolated instances")}</div>
        </div>
        <div class="panel">
          <div class="panel-head"><h2>Excluded from isolation</h2><span class="meta">tag IR-Exclude=true · notify only</span></div>
          <div class="panel-body">${d.excluded.ok ? (excluded.length ? html`<ul class="kv-list">${excluded.map((r) => html`<li>${resourceLabel(r.instance_id, r.name)}<span class="mono-sm">${r.private_ip || ""}</span></li>`)}</ul>` : html`<p class="muted">No instance is excluded.</p>`) : sectionNotice(d.excluded, "excluded instances")}</div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head"><h2>Recorded response actions</h2><span class="meta">incident register</span></div>
        ${d.actions.length ? html`<div class="table-wrap"><table class="table">
          <thead><tr><th>Time</th><th>Incident</th><th>Action</th><th>Result</th><th>By</th></tr></thead>
          <tbody>${d.actions.map((a) => html`<tr>
            <td class="mono num">${utcTime(a.executed_at)}<span class="sub-cell">${relative(a.executed_at)}</span></td>
            <td>${ctx.canOpen("incidents") ? html`<button type="button" class="link-btn mono" data-incident="${a.incident_id}">${a.incident_id}</button>` : html`<span class="mono">${a.incident_id}</span>`}</td>
            <td><span class="badge ${a.action_type === "rollback" ? "info" : a.action_type === "notify" ? "warn" : "ok"}">${ACTION_LABEL[a.action_type] || a.action_type}</span></td>
            <td class="small">${a.result}</td>
            <td class="mono-sm">${a.executed_by}</td>
          </tr>`)}</tbody></table></div>` : html`<div class="panel-body">${emptyState("No actions yet", "Actions appear here once the playbook has acted on an incident.", "play")}</div>`}
      </section>`);
  }
  const page = asyncPage(root, { load: (auto) => api.get(`/api/response${auto ? "?passive=1" : ""}`), draw, interval: 60000 });
  const off = on(root, "click", "[data-incident]", (_, b) => ctx.openIncident(b.dataset.incident));
  return () => { page.stop(); off(); };
}
