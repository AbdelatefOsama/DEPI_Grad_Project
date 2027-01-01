"""HTTP routes. Each route declares who may call it (auth level, page or action);
the server checks that before the handler runs."""

import csv
import io
import re
import threading
import uuid
from datetime import timedelta

from . import security
from .access import ROLES, PAGES, ACTIONS
from .audit import ACTIONS as AUDIT_ACTIONS
from .auth import clean_email, clean_name
from .aws import NotConfigured, classify, section
from .db import utcnow
from .server import HttpError, Response
from .services import compliance, edge, investigation, lab, monitoring, network, response_config
from .services import findings as gd
from .services.incidents import IncidentError, STATUS_LABEL, metrics as incident_metrics
from .settings import ALLOWED_IDLE


def register(app, ctx):
    db, aws, audit, auth, settings, incidents = ctx.db, ctx.aws, ctx.audit, ctx.auth, ctx.settings, ctx.incidents
    route = app.route
    athena_runs = {}
    athena_lock = threading.Lock()

    def aws_call(fn, *args, **kwargs):
        """Run an AWS write; turn failures into a clear HTTP error."""
        try:
            return fn(*args, **kwargs)
        except (HttpError, IncidentError, ValueError):
            raise
        except NotConfigured as error:
            raise HttpError(409, str(error), "not_configured")
        except Exception as error:  # noqa: BLE001
            err = classify(error)
            raise HttpError(403 if err.kind == "denied" else 502, err.message, f"aws_{err.kind}")

    def body(request):
        return request.json()

    # ================= health =================
    @route("GET", "/api/health", auth="public")
    def health_check(request):
        db.scalar("SELECT 1 AS ok")
        return {"status": "ok"}  # no version or engine: nothing to fingerprint for an unauthenticated caller

    # ================= setup & sign-in =================
    @route("GET", "/api/setup", auth="public")
    def setup_status(request):
        return {"required": auth.needs_setup()}

    @route("POST", "/api/setup", auth="public")
    def setup(request):
        auth.setup(request, body(request))
        return {"ok": True}

    @route("POST", "/api/auth/login", auth="public")
    def login(request):
        response = Response()
        stage = auth.login(request, response, body(request))
        response.body = {"stage": stage}
        return response

    @route("GET", "/api/auth/session", auth="public")
    def session_state(request):
        if not request.session:
            return {"stage": None, "setup_required": auth.needs_setup()}
        if request.session["stage"] != "active":
            return {"stage": request.session["stage"], "email": request.user["email"]}
        return {"stage": "active", **auth.me(request)}

    @route("POST", "/api/auth/password", auth="stage:change_password,active")
    def change_password(request):
        response = Response()
        response.body = {"stage": auth.change_password(request, response, body(request))}
        return response

    @route("GET", "/api/auth/enrol", auth="stage:enrol")
    def enrol_start(request):
        return auth.enrol_start(request)

    @route("POST", "/api/auth/enrol", auth="stage:enrol")
    def enrol_finish(request):
        response = Response({"stage": "active"})
        auth.enrol_finish(request, response, body(request))
        return response

    @route("POST", "/api/auth/mfa", auth="stage:mfa")
    def mfa(request):
        response = Response({"stage": "active"})
        auth.verify_mfa(request, response, body(request))
        return response

    @route("POST", "/api/auth/logout", auth="public")
    def logout(request):
        response = Response({"ok": True})
        reason = "Signed out after inactivity" if body(request).get("reason") == "idle" else "Signed out"
        auth.logout(request, response, reason)
        return response

    # ================= dashboard =================
    @route("GET", "/api/dashboard", page="dashboard")
    def dashboard(request):
        role = request.user["role"]
        active = db.query("SELECT i.incident_id, i.status FROM INCIDENT i WHERE i.status IN ('open','contained','investigating')")
        out = {
            "incidents": {"active": [r["incident_id"] for r in active], "open": len([r for r in active if r["status"] == "open"])},
            "findings": {"active": db.scalar("SELECT COUNT(*) AS n FROM THREAT_FINDING WHERE status = 'active'") or 0,
                         "high": db.scalar("SELECT COUNT(*) AS n FROM THREAT_FINDING WHERE status = 'active' AND severity >= 7") or 0},
            "metrics": incident_metrics(db),
            "threshold": response_config.current_threshold(aws, float(settings.get("default_threshold") or 7)),
            "health": section(monitoring.health, aws),
            "waf": section(edge.waf_metrics, aws),
            "sync": {"last": incidents.last_sync, "error": incidents.last_error},
        }
        if role in PAGES["alarms"]:
            out["alarms"] = section(monitoring.alarms, aws)
        if role in PAGES["incidents"]:
            latest = db.one("SELECT incident_id FROM INCIDENT ORDER BY detected_at DESC LIMIT 1")
            out["latest_incident"] = incidents.get(latest["incident_id"]) if latest else None
        if role in PAGES["threats"]:
            out["recent_findings"] = _findings_list(db, limit=6)
        if role in PAGES["response"]:
            out["quarantined"] = section(monitoring.instances_tagged, aws, "Compromised")
        return out

    # ================= threats =================
    @route("GET", "/api/threats", page="threats")
    def threats(request):
        q = request.query
        return {"findings": _findings_list(db, status=q.get("status", "active"), band=q.get("severity", "all"), search=q.get("q", "")),
                "threshold": response_config.current_threshold(aws, float(settings.get("default_threshold") or 7)),
                "sync": {"last": incidents.last_sync, "error": incidents.last_error}}

    @route("GET", "/api/threats/{finding_id}", page="threats")
    def threat(request):
        row = db.one("SELECT * FROM THREAT_FINDING WHERE finding_id = ?", (request.params["finding_id"],))
        if not row:
            raise HttpError(404, "Finding not found.")
        detail = gd.finding_detail(row)
        inc = db.one("SELECT incident_id, status FROM INCIDENT WHERE finding_id = ?", (row["finding_id"],))
        detail["incident"] = inc
        detail["rule"] = section(response_config.rule_info, aws)
        return detail

    @route("POST", "/api/threats/{finding_id}/archive", page="threats", action="finding.archive")
    def archive(request):
        fid = request.params["finding_id"]
        row = db.one("SELECT finding_id, finding_type, status FROM THREAT_FINDING WHERE finding_id = ?", (fid,))
        if not row:
            raise HttpError(404, "Finding not found.")
        archived = bool(body(request).get("archived", True))
        aws_call(gd.set_archived, aws, db, fid, archived)
        audit.record(request.user, "finding_archive", row["finding_type"], detail=f"{'Archived' if archived else 'Unarchived'} {fid}", ip=request.ip)
        return {"status": "archived" if archived else "active"}

    @route("POST", "/api/threats/sync", page="threats", limit=(3, 60))
    def sync_now(request):
        created = aws_call(incidents.sync)
        return {"created": created, "last": incidents.last_sync}

    # ================= incidents =================
    @route("GET", "/api/incidents", page="incidents")
    def incident_list(request):
        q = request.query
        scope = q.get("scope", "active")
        if scope not in ("active", "closed", "all"):
            scope = "active"
        return {"incidents": incidents.list(scope, q.get("q", "")[:80]), "metrics": incident_metrics(db)}

    @route("GET", "/api/incidents/{incident_id}", page="incidents")
    def incident(request):
        inc = incidents.get(request.params["incident_id"])
        if not inc:
            raise HttpError(404, "Incident not found.")
        return inc

    @route("POST", "/api/incidents/{incident_id}/status", page="incidents", action="incident.transition")
    def incident_status(request):
        data = body(request)
        iid = request.params["incident_id"]
        try:
            before = incidents.transition(iid, str(data.get("to", "")), request.user["email"], str(data.get("reason", ""))[:2000])
        except IncidentError as error:
            raise HttpError(422, str(error))
        audit.record(request.user, "incident_status", iid, detail=f"{STATUS_LABEL[before]} → {STATUS_LABEL[data['to']]}", ip=request.ip)
        return incidents.get(iid)

    @route("POST", "/api/incidents/{incident_id}/notes", page="incidents", action="incident.note")
    def incident_note(request):
        iid = request.params["incident_id"]
        text = str(body(request).get("body", ""))
        try:
            incidents.add_note(iid, request.user["email"], text)
        except IncidentError as error:
            raise HttpError(422, str(error))
        audit.record(request.user, "incident_note", iid, detail=text[:200], ip=request.ip)
        return incidents.get(iid)

    @route("POST", "/api/incidents/{incident_id}/runbook", page="incidents", action="runbook.check")
    def incident_runbook(request):
        data = body(request)
        iid = request.params["incident_id"]
        if not db.one("SELECT incident_id FROM INCIDENT WHERE incident_id = ?", (iid,)):
            raise HttpError(404, "Incident not found.")
        try:
            incidents.set_runbook(iid, str(data.get("runbook", "")), data.get("step"), data.get("done"), request.user["email"])
        except IncidentError as error:
            raise HttpError(422, str(error))
        if data.get("step"):
            audit.record(request.user, "runbook_step", iid, detail=f"{'Ticked' if data.get('done') else 'Unticked'} {data['step']}", ip=request.ip)
        return incidents.get(iid)

    @route("POST", "/api/incidents/{incident_id}/rollback", page="incidents", action="incident.rollback")
    def incident_rollback(request):
        iid = request.params["incident_id"]
        try:
            restored = aws_call(incidents.rollback, iid, request.user["email"])
        except IncidentError as error:
            raise HttpError(422, str(error))
        audit.record(request.user, "incident_rollback", iid, detail=f"Restored {', '.join(restored)}", ip=request.ip)
        aws.invalidate("ec2:tagged:")
        aws.invalidate("net:instances")
        return incidents.get(iid)

    # ================= alarms & response =================
    @route("GET", "/api/alarms", page="alarms")
    def alarm_list(request):
        return {"alarms": section(monitoring.alarms, aws)}

    @route("GET", "/api/response", page="response")
    def response_page(request):
        actions = db.query("SELECT a.action_id, a.incident_id, a.action_type, a.executed_by, a.executed_at, a.result FROM RESPONSE_ACTION a "
                           "WHERE a.action_type <> 'manual' ORDER BY a.executed_at DESC LIMIT 25")
        return {"rule": section(response_config.rule_info, aws), "function": section(monitoring.lambda_info, aws),
                "metrics": section(monitoring.lambda_metrics, aws), "runs": section(monitoring.lambda_runs, aws),
                "dlq": section(monitoring.dlq, aws), "excluded": section(monitoring.instances_tagged, aws, "IR-Exclude"),
                "quarantined": section(monitoring.instances_tagged, aws, "Compromised"), "actions": actions}

    # ================= investigation =================
    @route("GET", "/api/investigation", page="investigation")
    def queries(request):
        return investigation.catalogue(aws)

    @route("POST", "/api/investigation/run", page="investigation", action="query.run", limit=(20, 600))
    def run_query(request):
        data = body(request)
        qid = str(data.get("query", ""))
        params = data.get("params") or {}
        try:
            started = aws_call(investigation.start, aws, qid, params if isinstance(params, dict) else {})
        except investigation.QueryError as error:
            raise HttpError(422, str(error))
        with athena_lock:
            athena_runs[started["execution_id"]] = request.user["user_id"]
            if len(athena_runs) > 500:
                athena_runs.pop(next(iter(athena_runs)))
        detail = ", ".join(f"{k}={v}" for k, v in sorted(params.items()) if k in ("hours", "ip", "instance")) if isinstance(params, dict) else ""
        audit.record(request.user, "query_run", qid, detail=detail, ip=request.ip)
        return started

    @route("GET", "/api/investigation/run/{execution_id}", page="investigation", action="query.run")
    def query_result(request):
        eid = request.params["execution_id"]
        with athena_lock:
            owner = athena_runs.get(eid)
        if owner != request.user["user_id"]:
            raise HttpError(404, "Query run not found. Run the query again.")
        try:
            return aws_call(investigation.result, aws, eid)
        except investigation.QueryError as error:
            raise HttpError(422, str(error))

    # ================= network & edge =================
    @route("GET", "/api/network", page="network")
    def network_page(request):
        view = request.query.get("view", "overview")
        loaders = {"overview": network.overview, "groups": network.security_groups, "nacls": network.nacls,
                   "hybrid": network.hybrid, "instances": network.instances}
        if view not in loaders:
            raise HttpError(400, "Unknown view.")
        return {"view": view, "result": section(loaders[view], aws)}

    @route("GET", "/api/edge", page="edge")
    def edge_page(request):
        return {"acl": section(edge.web_acl, aws), "metrics": section(edge.waf_metrics, aws),
                "samples": section(edge.sampled, aws), "cloudfront": section(edge.cloudfront, aws)}

    # ================= compliance & reports =================
    @route("GET", "/api/compliance", page="compliance")
    def compliance_page(request):
        # A refresh re-runs ~30 AWS calls and a credential report: at most twice per 5 minutes per user.
        if request.query.get("refresh") == "1" and auth.rate_ok(f"compliance-refresh:{request.user['user_id']}", (2, 300)):
            aws.invalidate("compliance")
        result = section(compliance.run, aws)
        if result["ok"]:
            result["summary"] = compliance.summary(result["data"])
        return result

    @route("GET", "/api/reports/{kind}", page="reports", limit=(60, 600))
    def report(request):
        kind = request.params["kind"]
        days = int(request.query.get("days", "7")) if request.query.get("days", "7").isdigit() else 7
        days = days if days in (1, 7, 30, 90) else 7
        data = _report(kind, days)
        if request.query.get("format") == "csv":
            buffer = io.StringIO()
            writer = csv.writer(buffer)
            writer.writerow(data["head"])
            writer.writerows(_csv_safe(row) for row in data["rows"])
            name = f"niletech-{kind}-report-{utcnow():%Y-%m-%d}.csv"
            audit.record(request.user, "report_export", name, detail=f"CSV · {len(data['rows'])} rows", ip=request.ip)
            return Response(buffer.getvalue(), content_type="text/csv",
                            headers={"Content-Disposition": f'attachment; filename="{name}"'})
        return data

    def _report(kind, days):
        since = utcnow() - timedelta(days=days)
        if kind == "incidents":
            rows = db.query("SELECT i.incident_id, f.finding_type, f.severity, f.resource_id, i.status, i.detected_at, i.contained_at, "
                            "i.resolved_at, f.first_seen_at, f.is_sample FROM INCIDENT i JOIN THREAT_FINDING f ON f.finding_id = i.finding_id "
                            "WHERE i.detected_at >= ? ORDER BY i.detected_at DESC", (since,))
            m = incident_metrics(db, days)
            secs = lambda a, b: round((a - b).total_seconds()) if a and b else ""  # noqa: E731
            return {"title": "Incident report", "period_days": days, "generated_at": utcnow(),
                    "summary": [["Incidents", len(rows)], ["Still active", len([r for r in rows if r["status"] in ("open", "contained", "investigating")])],
                                ["Mean time to detect (s)", m["mttd_seconds"] if m["mttd_seconds"] is not None else "—"],
                                ["Mean time to contain (s)", m["mttc_seconds"] if m["mttc_seconds"] is not None else "—"]],
                    "head": ["Incident", "Finding type", "Severity", "Resource", "Status", "Detected (UTC)", "Time to detect (s)", "Time to contain (s)", "Drill"],
                    "rows": [[r["incident_id"], r["finding_type"], f"{float(r['severity']):.1f}", r["resource_id"], STATUS_LABEL[r["status"]],
                              r["detected_at"].strftime("%Y-%m-%d %H:%M:%S"), secs(r["detected_at"], r["first_seen_at"]),
                              secs(r["contained_at"], r["detected_at"]), "yes" if r["is_sample"] else ""] for r in rows]}
        if kind == "compliance":
            result = aws_call(compliance.run, aws)
            s = compliance.summary(result)
            return {"title": "Compliance report", "period_days": None, "generated_at": result["checked_at"],
                    "summary": [["Score", f"{s['score']}%" if s["score"] is not None else "—"], ["Passing", s["pass"]], ["Failing", s["fail"]], ["Could not check", s["error"]]],
                    "head": ["Control", "Section", "Title", "Result", "Evidence", "Remediation"],
                    "rows": [[c["id"], c["section"], c["title"], c["status"].capitalize(), c["evidence"], c["fix"] if c["status"] != "pass" else ""] for c in result["checks"]]}
        if kind == "operations":
            rows = db.query("SELECT finding_type, severity, resource_id, status, last_seen_at, is_sample FROM THREAT_FINDING WHERE last_seen_at >= ? ORDER BY last_seen_at DESC", (since,))
            alarms = section(monitoring.alarms, aws)
            waf = section(edge.waf_metrics, aws)
            out_rows = [["Finding", f"{r['finding_type']} on {r['resource_id']}", f"Severity {float(r['severity']):.1f} · {r['status']}{' · sample' if r['is_sample'] else ''} · {r['last_seen_at']:%Y-%m-%d %H:%M}"] for r in rows]
            if alarms["ok"]:
                out_rows += [["Alarm", a["name"], f"{a['state']} · {a['alarms_24h']} time(s) in ALARM in 24 h"] for a in alarms["data"]]
            if waf["ok"]:
                out_rows += [["WAF rule", rule, f"{int(n)} blocked in 24 h"] for rule, n in sorted(waf["data"]["by_rule"].items())]
            return {"title": "Security operations summary", "period_days": days, "generated_at": utcnow(),
                    "summary": [["Findings", len(rows)], ["High and critical", len([r for r in rows if float(r["severity"]) >= 7])],
                                ["WAF blocked (24 h)", waf["data"]["blocked"] if waf["ok"] else "—"],
                                ["Alarms in ALARM now", len([a for a in alarms["data"] if a["state"] == "ALARM"]) if alarms["ok"] else "—"]],
                    "head": ["Item", "Detail", "Value"], "rows": out_rows}
        raise HttpError(404, "Unknown report.")

    # ================= drills =================
    @route("GET", "/api/lab", page="lab")
    def lab_page(request):
        history = db.query("SELECT at, actor, target, outcome, detail FROM AUDIT_LOG WHERE action = 'simulation' ORDER BY at DESC LIMIT 20")
        return {"scenarios": lab.scenarios(aws.config), "sample_types": lab.SAMPLE_TYPES, "instances": section(lab.drill_instances, aws),
                "drill_tag": aws.config.drill_tag, "history": history}

    @route("POST", "/api/lab/run", page="lab", action="simulate.run", limit=(10, 600))
    def lab_run(request):
        data = body(request)
        scenario = str(data.get("scenario", ""))
        label = next((s["label"] for s in lab.scenarios(aws.config) if s["id"] == scenario), None)
        if not label:
            raise HttpError(422, "Unknown drill.")
        try:
            if scenario == "sample-findings":
                types = data.get("types") or []
                message = aws_call(lab.sample_findings, aws, [str(t) for t in types][:10])
            elif scenario == "c2-dns":
                message = aws_call(lab.c2_dns, aws, str(data.get("instance", "")))
            else:
                message = aws_call(lab.denied_call, aws)
        except lab.DrillError as error:
            raise HttpError(422, str(error))
        except HttpError as error:
            audit.record(request.user, "simulation", label, "failed", error.message, request.ip)
            raise
        audit.record(request.user, "simulation", label, detail=message, ip=request.ip)
        return {"message": message}

    # ================= administration: users =================
    @route("GET", "/api/users", page="users")
    def users(request):
        rows = db.query("SELECT user_id, email, name, role, status, mfa_enrolled, must_change_password, locked_until, last_login_at, created_at "
                        "FROM PLATFORM_USER ORDER BY created_at")
        now = utcnow()
        for r in rows:
            r["locked"] = bool(r["locked_until"] and r["locked_until"] > now)
            r["mfa_enrolled"] = bool(r["mfa_enrolled"])
            r["must_change_password"] = bool(r["must_change_password"])
            r["managed"] = ctx.roster.managed(r["email"])
            r.pop("locked_until")
        return {"users": rows, "roles": ROLES, "pages": PAGES, "actions": ACTIONS, "roster": ctx.roster.status()}

    def _user(user_id):
        row = db.one("SELECT * FROM PLATFORM_USER WHERE user_id = ?", (user_id,))
        if not row:
            raise HttpError(404, "User not found.")
        return row

    def _guard_admin_change(request, target, change):
        if target["user_id"] == request.user["user_id"] and change in ("role", "disable"):
            raise HttpError(409, "You can't change your own role or disable your own account.")
        if target["role"] == "admin" and target["status"] == "active" and change in ("role", "disable"):
            admins = db.scalar("SELECT COUNT(*) AS n FROM PLATFORM_USER WHERE role = 'admin' AND status = 'active'")
            if admins <= 1:
                raise HttpError(409, "This is the last active admin. Make another user admin first.")

    @route("POST", "/api/users", page="users", action="users.manage", limit=(20, 600))
    def create_user(request):
        data = body(request)
        name, email = clean_name(data.get("name")), clean_email(data.get("email"))
        role = str(data.get("role", ""))
        if role not in ROLES:
            raise HttpError(422, "Choose a role.", extra={"field": "role"})
        if db.one("SELECT user_id FROM PLATFORM_USER WHERE email = ?", (email,)):
            raise HttpError(422, "A user with this e-mail already exists.", extra={"field": "email"})
        temp = security.temporary_password()
        now = utcnow()
        db.insert("PLATFORM_USER", {
            "user_id": str(uuid.uuid4()), "email": email, "name": name, "role": role, "status": "active",
            "password_hash": security.hash_password(temp), "must_change_password": 1, "password_changed_at": None,
            "mfa_secret": None, "mfa_enrolled": 0, "last_totp_step": 0, "failed_attempts": 0, "locked_until": None,
            "last_login_at": None, "created_at": now, "updated_at": now,
        })
        audit.record(request.user, "user_change", email, detail=f"Created with role {ROLES[role]['label']}", ip=request.ip)
        return {"email": email, "temporary_password": temp}

    @route("PATCH", "/api/users/{user_id}", page="users", action="users.manage")
    def update_user(request):
        target = _user(request.params["user_id"])
        data = body(request)
        changes, details = {}, []
        if "role" in data and data["role"] != target["role"]:
            if data["role"] not in ROLES:
                raise HttpError(422, "Unknown role.")
            if ctx.roster.managed(target["email"]):
                raise HttpError(409, "This account's role is set in the Terraform user list (platform_users in users.auto.tfvars). "
                                     "Change it there and run terraform apply.", "managed_by_terraform")
            _guard_admin_change(request, target, "role")
            changes["role"] = data["role"]
            details.append(f"Role {ROLES[target['role']]['label']} → {ROLES[data['role']]['label']}")
        if "status" in data and data["status"] != target["status"]:
            if data["status"] not in ("active", "disabled"):
                raise HttpError(422, "Unknown status.")
            if data["status"] == "disabled":
                _guard_admin_change(request, target, "disable")
            changes["status"] = data["status"]
            details.append("Account disabled" if data["status"] == "disabled" else "Account enabled")
        if not changes:
            return {"ok": True}
        changes["updated_at"] = utcnow()
        db.update("PLATFORM_USER", changes, "user_id = ?", (target["user_id"],))
        if "role" in changes or changes.get("status") == "disabled":
            db.execute("DELETE FROM USER_SESSION WHERE user_id = ?", (target["user_id"],))  # takes effect at once
        audit.record(request.user, "user_change", target["email"], detail=" · ".join(details), ip=request.ip)
        return {"ok": True}

    @route("POST", "/api/users/{user_id}/reset-mfa", page="users", action="users.manage", limit=(20, 600))
    def reset_mfa(request):
        target = _user(request.params["user_id"])
        if target["user_id"] == request.user["user_id"]:
            raise HttpError(409, "Ask another admin to reset your own MFA.")
        db.update("PLATFORM_USER", {"mfa_secret": None, "mfa_enrolled": 0, "last_totp_step": 0, "updated_at": utcnow()}, "user_id = ?", (target["user_id"],))
        db.execute("DELETE FROM USER_SESSION WHERE user_id = ?", (target["user_id"],))
        audit.record(request.user, "user_change", target["email"], detail="MFA reset — must register a new authenticator", ip=request.ip)
        return {"ok": True}

    @route("POST", "/api/users/{user_id}/reset-password", page="users", action="users.manage", limit=(20, 600))
    def reset_password(request):
        target = _user(request.params["user_id"])
        if target["user_id"] == request.user["user_id"]:
            raise HttpError(409, "Change your own password from your account menu.")
        temp = security.temporary_password()
        db.update("PLATFORM_USER", {"password_hash": security.hash_password(temp), "must_change_password": 1, "failed_attempts": 0,
                                    "locked_until": None, "updated_at": utcnow()}, "user_id = ?", (target["user_id"],))
        db.execute("DELETE FROM USER_SESSION WHERE user_id = ?", (target["user_id"],))
        audit.record(request.user, "user_change", target["email"], detail="Temporary password issued", ip=request.ip)
        return {"email": target["email"], "temporary_password": temp}

    @route("POST", "/api/users/{user_id}/unlock", page="users", action="users.manage")
    def unlock(request):
        target = _user(request.params["user_id"])
        db.update("PLATFORM_USER", {"failed_attempts": 0, "locked_until": None, "updated_at": utcnow()}, "user_id = ?", (target["user_id"],))
        audit.record(request.user, "user_change", target["email"], detail="Unlocked after failed sign-ins", ip=request.ip)
        return {"ok": True}

    # ================= administration: audit =================
    @route("GET", "/api/audit", page="audit")
    def audit_log(request):
        q = request.query
        where, params = [], []
        if q.get("actor"):
            where.append("actor = ?")
            params.append(q["actor"][:254])
        if q.get("action") in AUDIT_ACTIONS:
            where.append("action = ?")
            params.append(q["action"])
        if q.get("outcome") in ("success", "failed", "denied"):
            where.append("outcome = ?")
            params.append(q["outcome"])
        if q.get("q"):
            where.append("(target LIKE ? OR detail LIKE ? OR actor LIKE ?)")
            params += [f"%{q['q'][:100]}%"] * 3
        sql_where = (" WHERE " + " AND ".join(where)) if where else ""
        limit = min(500, int(q.get("limit", "100")) if q.get("limit", "100").isdigit() else 100)
        offset = int(q.get("offset", "0")) if q.get("offset", "0").isdigit() else 0
        rows = db.query(f"SELECT * FROM AUDIT_LOG{sql_where} ORDER BY at DESC, audit_id DESC LIMIT {limit} OFFSET {offset}", params)
        total = db.scalar(f"SELECT COUNT(*) AS n FROM AUDIT_LOG{sql_where}", params)
        day = utcnow() - timedelta(hours=24)
        stats = {
            "events": db.scalar("SELECT COUNT(*) AS n FROM AUDIT_LOG WHERE at >= ?", (day,)),
            "users": db.scalar("SELECT COUNT(DISTINCT actor) AS n FROM AUDIT_LOG WHERE at >= ?", (day,)),
            "failed_sign_ins": db.scalar("SELECT COUNT(*) AS n FROM AUDIT_LOG WHERE at >= ? AND action IN ('sign_in','mfa') AND outcome <> 'success'", (day,)),
            "denied": db.scalar("SELECT COUNT(*) AS n FROM AUDIT_LOG WHERE at >= ? AND action = 'access_denied'", (day,)),
            "changes": db.scalar("SELECT COUNT(*) AS n FROM AUDIT_LOG WHERE at >= ? AND action IN ('user_change','settings_change','resource_exclude')", (day,)),
        }
        actors = [r["actor"] for r in db.query("SELECT DISTINCT actor FROM AUDIT_LOG ORDER BY actor LIMIT 500")]
        return {"rows": rows, "total": total, "stats": stats, "actors": actors, "actions": AUDIT_ACTIONS}

    @route("GET", "/api/audit/export", page="audit", limit=(10, 600))
    def audit_export(request):
        rows = db.query("SELECT at, actor, action, target, outcome, detail, ip FROM AUDIT_LOG ORDER BY at DESC LIMIT 50000")
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["time_utc", "user", "event", "target", "outcome", "detail", "source_ip"])
        writer.writerows(_csv_safe([r["at"].strftime("%Y-%m-%dT%H:%M:%SZ"), r["actor"], r["action"], r["target"], r["outcome"], r["detail"], r["ip"]]) for r in rows)
        name = f"niletech-audit-log-{utcnow():%Y-%m-%d}.csv"
        audit.record(request.user, "report_export", name, detail=f"Audit log CSV · {len(rows)} rows", ip=request.ip)
        return Response(buffer.getvalue(), content_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}"'})

    # ================= administration: settings =================
    @route("GET", "/api/config", page="config")
    def config_page(request):
        return {
            "idle_minutes": int(settings.get("idle_minutes") or 30), "idle_options": ALLOWED_IDLE,
            "rule": section(response_config.rule_info, aws), "recipients": section(response_config.recipients, aws),
            "instances": section(network.instances, aws),
            "service": {"version": ctx.version, "database": db.engine, "region": aws.config.region,
                        "sync_interval": aws.config.sync_interval, "last_sync": incidents.last_sync, "sync_error": incidents.last_error},
        }

    @route("PUT", "/api/config/idle", page="config", action="settings.manage")
    def set_idle(request):
        value = body(request).get("minutes")
        if value not in ALLOWED_IDLE:
            raise HttpError(422, "Choose 15, 30 or 60 minutes.")
        before = settings.get("idle_minutes")
        settings.set("idle_minutes", value, request.user["email"])
        audit.record(request.user, "settings_change", "idle_minutes", detail=f"Idle sign-out {before} → {value} min", ip=request.ip)
        return {"ok": True}

    @route("PUT", "/api/config/threshold", page="config", action="settings.manage")
    def set_threshold(request):
        try:
            value = float(body(request).get("threshold"))
        except (TypeError, ValueError):
            raise HttpError(422, "Choose a threshold between 4.0 and 9.0.")
        if not 4.0 <= value <= 9.0 or (value * 2) % 1:
            raise HttpError(422, "Choose a threshold between 4.0 and 9.0 in steps of 0.5.")
        before = section(response_config.rule_info, aws)
        aws_call(response_config.set_threshold, aws, value)
        settings.set("default_threshold", value, request.user["email"])
        old = before["data"]["threshold"] if before["ok"] else "?"
        audit.record(request.user, "settings_change", aws.config.event_rule, detail=f"Response threshold {old} → {value}", ip=request.ip)
        return {"ok": True}

    @route("PUT", "/api/config/auto-isolation", page="config", action="settings.manage")
    def set_auto(request):
        enabled = bool(body(request).get("enabled"))
        aws_call(response_config.set_enabled, aws, enabled)
        audit.record(request.user, "settings_change", aws.config.event_rule,
                     detail="Automatic response enabled (rule ENABLED)" if enabled else "Automatic response disabled (rule DISABLED)", ip=request.ip)
        return {"ok": True}

    @route("POST", "/api/config/recipients", page="config", action="settings.manage", limit=(20, 600))
    def add_recipient(request):
        email = str(body(request).get("email", "")).strip().lower()
        try:
            aws_call(response_config.add_recipient, aws, email)
        except ValueError as error:
            raise HttpError(422, str(error))
        audit.record(request.user, "settings_change", "alert recipients", detail=f"Subscribed {email} (confirmation e-mail sent)", ip=request.ip)
        return {"ok": True}

    @route("DELETE", "/api/config/recipients", page="config", action="settings.manage")
    def remove_recipient(request):
        data = body(request)
        arn = str(data.get("subscription_arn", ""))
        current = aws_call(response_config.recipients, aws)
        confirmed = [r for r in current if r["subscription_arn"]]
        if len(confirmed) <= 1 and any(r["subscription_arn"] == arn for r in confirmed):
            raise HttpError(409, "Keep at least one confirmed recipient, or nobody gets security alerts.")
        try:
            aws_call(response_config.remove_recipient, aws, arn)
        except ValueError as error:
            raise HttpError(422, str(error))
        who = next((r["endpoint"] for r in current if r["subscription_arn"] == arn), arn)
        audit.record(request.user, "settings_change", "alert recipients", detail=f"Unsubscribed {who}", ip=request.ip)
        return {"ok": True}

    @route("PUT", "/api/config/exclude", action="resource.exclude", page="config")
    def exclude(request):
        data = body(request)
        instance_id = str(data.get("instance_id", ""))
        if not re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id):
            raise HttpError(422, "Unknown instance.")
        excluded = bool(data.get("excluded"))
        aws_call(network.set_exclude, aws, instance_id, excluded)
        audit.record(request.user, "resource_exclude", instance_id,
                     detail="Tagged IR-Exclude=true" if excluded else "Removed IR-Exclude tag", ip=request.ip)
        return {"ok": True}


def _findings_list(db, status="active", band="all", search="", limit=300):
    where, params = [], []
    if status in ("active", "archived"):
        where.append("f.status = ?")
        params.append(status)
    if band == "high":
        where.append("f.severity >= 7")
    elif band == "medium":
        where.append("f.severity >= 4 AND f.severity < 7")
    elif band == "low":
        where.append("f.severity < 4")
    if search:
        where.append("(f.finding_type LIKE ? OR f.resource_id LIKE ? OR f.title LIKE ?)")
        params += [f"%{search[:80]}%"] * 3
    sql = ("SELECT f.finding_id, f.finding_type, f.severity, f.status, f.title, f.resource_id, f.resource_type, f.last_seen_at, "
           "f.first_seen_at, f.event_count, f.is_sample, i.incident_id, i.status AS incident_status, r.name AS resource_name "
           "FROM THREAT_FINDING f LEFT JOIN INCIDENT i ON i.finding_id = f.finding_id LEFT JOIN AWS_RESOURCE r ON r.resource_id = f.resource_id")
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += f" ORDER BY f.last_seen_at DESC LIMIT {int(limit)}"
    rows = db.query(sql, params)
    for r in rows:
        r["severity"] = float(r["severity"])
        r["is_sample"] = bool(r["is_sample"])
    return rows


def _csv_safe(row):
    """Stop spreadsheet formula injection: prefix cells that start with = + - @ with a quote."""
    out = []
    for cell in row:
        text = "" if cell is None else str(cell)
        out.append("'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text)
    return out
