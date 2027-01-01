"""Incident register (INCIDENT, RESPONSE_ACTION, EBS_SNAPSHOT) kept in step with AWS.

The isolate-instance Lambda acts on AWS; the platform follows what it did through the
tags it leaves on the instance (project design, System Design Part 1):
  Compromised=true, IR-Finding=<finding id>, IR-IsolatedAt=<ISO time>, IR-OriginalSGs=<sg-1,sg-2>
and through EBS snapshots tagged IR-Finding=<finding id>.
"""

import logging
import threading
import uuid
from datetime import timedelta

from ..aws import tags_of
from ..db import from_json, to_json, utcnow
from . import findings as gd
from .response_config import current_threshold

log = logging.getLogger("niletech.incidents")

STATUS_LABEL = {"open": "Open", "contained": "Contained", "investigating": "Investigating",
                "resolved": "Resolved", "false_positive": "False positive"}
ACTIVE = ("open", "contained", "investigating")
TRANSITIONS = {
    "open": ("contained", "investigating"),
    "contained": ("investigating",),
    "investigating": ("resolved", "false_positive"),
    "resolved": (),
    "false_positive": (),
}
RUNBOOK_STEPS = {
    "compromised-ec2": [f"cmp-{i}" for i in range(1, 10)],
    "false-positive": [f"rb-{i}" for i in range(1, 6)],
}
LAMBDA_ACTOR = "lambda:isolate-instance"


class IncidentError(Exception):
    pass


def _action(db, incident_id, action_type, executed_by, result, executed_at=None, previous_state=None, rollback_status=None):
    action_id = f"act-{uuid.uuid4().hex[:16]}"
    db.insert("RESPONSE_ACTION", {
        "action_id": action_id, "incident_id": incident_id, "action_type": action_type, "executed_by": executed_by[:150],
        "executed_at": executed_at or utcnow(), "result": result,
        "previous_state": to_json(previous_state) if previous_state is not None else None, "rollback_status": rollback_status,
    })
    return action_id


class Incidents:
    def __init__(self, db, aws, settings):
        self.db, self.aws, self.settings = db, aws, settings
        self.lock = threading.Lock()
        self.last_sync = None
        self.last_error = None

    # ---------- background sync ----------
    def sync(self):
        """Pull new or changed GuardDuty findings, open incidents for matches, follow the playbook's work."""
        with self.lock:
            cursor = self.settings.get("sync_cursor")
            since = gd.parse_time(cursor) - gd.OVERLAP if cursor else utcnow() - timedelta(days=gd.FIRST_SYNC_DAYS)
            started = utcnow()
            threshold = current_threshold(self.aws, float(self.settings.get("default_threshold") or 7.0))
            created = 0
            for finding in gd.fetch_updated(self.aws, since):
                row, _new = gd.upsert(self.db, finding)
                if self._matches(row, threshold) and self._open_incident(row):
                    created += 1
            self.settings.set("sync_cursor", started.isoformat())
            self.track()
            self.last_sync, self.last_error = utcnow(), None
            if created:
                log.info("opened %s incident(s)", created)
            return created

    @staticmethod
    def _matches(row, threshold):
        return row["resource_type"] == "Instance" and float(row["severity"]) >= threshold and row["status"] == "active"

    def _open_incident(self, row):
        if self.db.one("SELECT incident_id FROM INCIDENT WHERE finding_id = ?", (row["finding_id"],)):
            return False
        # detected = when GuardDuty produced the finding; MTTD compares it with the first event seen.
        detected = gd.parse_time((from_json(row["raw_json"], {}) or {}).get("CreatedAt")) or row["first_seen_at"] or utcnow()
        year = utcnow().year
        with self.db.transaction():
            count = self.db.scalar("SELECT COUNT(*) AS n FROM INCIDENT WHERE incident_id LIKE ?", (f"INC-{year}-%",)) or 0
            incident_id = f"INC-{year}-{count + 1:03d}"
            self.db.insert("INCIDENT", {"incident_id": incident_id, "finding_id": row["finding_id"], "detected_at": detected,
                                        "status": "open", "resolved_at": None, "contained_at": None, "resolution_note": None,
                                        "updated_at": utcnow()})
            note = "Opened from a GuardDuty sample finding (drill). There is no real instance to isolate." if row["is_sample"] else \
                f"Opened: {row['finding_type']} (severity {float(row['severity']):.1f}) on {row['resource_id']} matched the response rule."
            _action(self.db, incident_id, "manual", "platform", note)
        return True

    def track(self):
        """Record what the isolate-instance playbook did for active incidents."""
        rows = self.db.query(
            "SELECT i.incident_id, i.status, i.detected_at, f.finding_id, f.resource_id, f.is_sample FROM INCIDENT i "
            "JOIN THREAT_FINDING f ON f.finding_id = i.finding_id WHERE i.status IN ('open','contained','investigating') AND f.is_sample = 0")
        if not rows:
            return
        ec2 = self.aws.client("ec2")
        ids = sorted({r["resource_id"] for r in rows if r["resource_id"].startswith("i-")})
        instances = {}
        for start in range(0, len(ids), 100):
            try:
                for res in ec2.describe_instances(InstanceIds=ids[start:start + 100]).get("Reservations", []):
                    for inst in res.get("Instances", []):
                        instances[inst["InstanceId"]] = inst
            except Exception as error:  # noqa: BLE001 - one terminated id must not stop tracking the rest
                if "InvalidInstanceID" not in str(error):
                    raise
                for one in ids[start:start + 100]:
                    try:
                        for res in ec2.describe_instances(InstanceIds=[one]).get("Reservations", []):
                            for inst in res.get("Instances", []):
                                instances[inst["InstanceId"]] = inst
                    except Exception:  # noqa: BLE001
                        continue
        snapshots = {}
        finding_ids = [r["finding_id"] for r in rows]
        for start in range(0, len(finding_ids), 50):
            page = ec2.describe_snapshots(OwnerIds=["self"], Filters=[{"Name": "tag:IR-Finding", "Values": finding_ids[start:start + 50]}])
            for snap in page.get("Snapshots", []):
                snapshots.setdefault(tags_of(snap).get("IR-Finding"), []).append(snap)
        for row in rows:
            self._track_one(row, instances.get(row["resource_id"]), snapshots.get(row["finding_id"], []))

    def _track_one(self, row, instance, snaps):
        incident_id = row["incident_id"]
        done = {(a["action_type"], a["result"]) for a in self.db.query(
            "SELECT action_type, result FROM RESPONSE_ACTION WHERE incident_id = ?", (incident_id,))}
        types = {t for t, _ in done}
        with self.db.transaction():
            if instance is None:
                if not any(r.startswith("Instance not found") for _, r in done):
                    _action(self.db, incident_id, "manual", "platform", f"Instance not found in {self.aws.config.region}: it may have been terminated.")
                return
            tags = tags_of(instance)
            state = instance.get("State", {}).get("Name", "")
            self._update_resource(row["resource_id"], tags, state, instance)
            if tags.get("IR-Exclude") == "true" and "notify" not in types:
                _action(self.db, incident_id, "notify", LAMBDA_ACTOR, "Instance is tagged IR-Exclude=true: the playbook notifies only. Isolate it by hand if needed.")
            if tags.get("Compromised") == "true" and tags.get("IR-Finding", row["finding_id"]) == row["finding_id"] and "quarantine_sg" not in types:
                at = gd.parse_time(tags.get("IR-IsolatedAt")) or utcnow()
                original = [g for g in (tags.get("IR-OriginalSGs") or "").split(",") if g]
                groups = ", ".join(g.get("GroupName", g.get("GroupId")) for g in instance.get("SecurityGroups", []))
                _action(self.db, incident_id, "quarantine_sg", LAMBDA_ACTOR, f"Security groups replaced; now: {groups}.", at,
                        previous_state={"security_groups": original}, rollback_status="available" if original else None)
                _action(self.db, incident_id, "tag_instance", LAMBDA_ACTOR, "Tagged Compromised=true, IR-Finding, IR-IsolatedAt, IR-OriginalSGs.", at)
                if row["status"] == "open":
                    self.db.update("INCIDENT", {"status": "contained", "contained_at": at, "updated_at": utcnow()}, "incident_id = ?", (incident_id,))
            for snap in snaps:
                self._track_snapshot(incident_id, row["resource_id"], snap)

    def _update_resource(self, resource_id, tags, state, instance):
        status = "quarantined" if tags.get("Compromised") == "true" else {"running": "running", "pending": "running", "stopped": "stopped",
                                                                         "stopping": "stopped", "terminated": "terminated",
                                                                         "shutting-down": "terminated"}.get(state, "running")
        self.db.update("AWS_RESOURCE", {"status": status, "name": (tags.get("Name") or resource_id)[:150]}, "resource_id = ?", (resource_id,))

    def _track_snapshot(self, incident_id, resource_id, snap):
        sid = snap["SnapshotId"]
        status = {"pending": "pending", "completed": "completed", "error": "error"}.get(snap.get("State"), "pending")
        existing = self.db.one("SELECT snapshot_id, status FROM EBS_SNAPSHOT WHERE snapshot_id = ?", (sid,))
        if existing:
            if existing["status"] != status:
                self.db.update("EBS_SNAPSHOT", {"status": status}, "snapshot_id = ?", (sid,))
            return
        action_id = _action(self.db, incident_id, "snapshot_ebs", LAMBDA_ACTOR,
                            f"Snapshot {sid} of {snap.get('VolumeId')} ({snap.get('VolumeSize')} GiB, {'encrypted' if snap.get('Encrypted') else 'NOT encrypted'}).",
                            gd.parse_time(snap.get("StartTime")))
        self.db.insert("EBS_SNAPSHOT", {"snapshot_id": sid, "action_id": action_id, "resource_id": resource_id,
                                        "created_at": gd.parse_time(snap.get("StartTime")) or utcnow(), "status": status})

    # ---------- reads ----------
    def list(self, scope="active", search=""):
        where, params = [], []
        if scope == "active":
            where.append("i.status IN ('open','contained','investigating')")
        elif scope == "closed":
            where.append("i.status IN ('resolved','false_positive')")
        if search:
            where.append("(i.incident_id LIKE ? OR f.resource_id LIKE ? OR f.finding_type LIKE ?)")
            params += [f"%{search}%"] * 3
        sql = ("SELECT i.*, f.finding_type, f.severity, f.resource_id, f.is_sample, r.name AS resource_name FROM INCIDENT i "
               "JOIN THREAT_FINDING f ON f.finding_id = i.finding_id LEFT JOIN AWS_RESOURCE r ON r.resource_id = f.resource_id")
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY i.detected_at DESC LIMIT 500"
        return [self._summary(r) for r in self.db.query(sql, params)]

    @staticmethod
    def _summary(r):
        return {"incident_id": r["incident_id"], "finding_id": r["finding_id"], "status": r["status"],
                "detected_at": r["detected_at"], "contained_at": r.get("contained_at"), "resolved_at": r["resolved_at"],
                "finding_type": r["finding_type"], "severity": float(r["severity"]), "resource_id": r["resource_id"],
                "resource_name": r.get("resource_name"), "is_sample": bool(r.get("is_sample"))}

    def get(self, incident_id):
        row = self.db.one(
            "SELECT i.*, f.finding_type, f.severity, f.resource_id, f.is_sample, r.name AS resource_name FROM INCIDENT i "
            "JOIN THREAT_FINDING f ON f.finding_id = i.finding_id LEFT JOIN AWS_RESOURCE r ON r.resource_id = f.resource_id "
            "WHERE i.incident_id = ?", (incident_id,))
        if not row:
            return None
        finding = self.db.one("SELECT * FROM THREAT_FINDING WHERE finding_id = ?", (row["finding_id"],))
        actions = self.db.query("SELECT * FROM RESPONSE_ACTION WHERE incident_id = ? ORDER BY executed_at, action_id", (incident_id,))
        notes = self.db.query("SELECT note_id, author, body, created_at FROM INCIDENT_NOTE WHERE incident_id = ? ORDER BY created_at", (incident_id,))
        snaps = self.db.query("SELECT snapshot_id, created_at, status FROM EBS_SNAPSHOT WHERE resource_id = ? ORDER BY created_at", (row["resource_id"],))
        runbook = self.db.one("SELECT runbook, steps_json, updated_at, updated_by FROM INCIDENT_RUNBOOK WHERE incident_id = ?", (incident_id,))
        rollback_ready = any(a["action_type"] == "quarantine_sg" and a["rollback_status"] == "available" for a in actions)
        return {
            **self._summary(row), "resolution_note": row.get("resolution_note"),
            "finding": gd.finding_detail(finding),
            "actions": [{"action_id": a["action_id"], "type": a["action_type"], "by": a["executed_by"], "at": a["executed_at"],
                         "result": a["result"], "previous_state": from_json(a["previous_state"]), "rollback_status": a["rollback_status"]} for a in actions],
            "notes": notes, "snapshots": snaps,
            "runbook": {"id": runbook["runbook"] if runbook else ("false-positive" if row["status"] == "false_positive" else "compromised-ec2"),
                        "steps": from_json(runbook["steps_json"], {}) if runbook else {}},
            "transitions": list(TRANSITIONS[row["status"]]),
            "rollback_available": rollback_ready and row["status"] in ACTIVE,
        }

    # ---------- changes ----------
    def transition(self, incident_id, to, user_email, reason=""):
        current = self.db.one("SELECT status FROM INCIDENT WHERE incident_id = ?", (incident_id,))
        if not current:
            raise IncidentError("Incident not found.")
        if to not in TRANSITIONS[current["status"]]:
            raise IncidentError(f"An incident can't move from {STATUS_LABEL[current['status']]} to {STATUS_LABEL.get(to, to)}.")
        reason = (reason or "").strip()
        if to in ("resolved", "false_positive") and len(reason) < 10:
            raise IncidentError("Write a short reason (at least 10 characters) before closing the incident.")
        now = utcnow()
        values = {"status": to, "updated_at": now}
        if to == "contained":
            values["contained_at"] = now
        if to in ("resolved", "false_positive"):
            values.update(resolved_at=now, resolution_note=reason)
        with self.db.transaction():
            self.db.update("INCIDENT", values, "incident_id = ?", (incident_id,))
            _action(self.db, incident_id, "manual", user_email,
                    f"Status {STATUS_LABEL[current['status']]} → {STATUS_LABEL[to]}." + (f" {reason}" if reason else ""))
        return current["status"]

    def add_note(self, incident_id, user_email, body):
        body = (body or "").strip()
        if not 2 <= len(body) <= 4000:
            raise IncidentError("A note must be between 2 and 4000 characters.")
        if not self.db.one("SELECT incident_id FROM INCIDENT WHERE incident_id = ?", (incident_id,)):
            raise IncidentError("Incident not found.")
        self.db.insert("INCIDENT_NOTE", {"incident_id": incident_id, "author": user_email, "body": body, "created_at": utcnow()})

    def set_runbook(self, incident_id, runbook_id, step=None, done=None, user_email=""):
        if runbook_id not in RUNBOOK_STEPS:
            raise IncidentError("Unknown runbook.")
        if step is not None and step not in RUNBOOK_STEPS[runbook_id]:
            raise IncidentError("Unknown runbook step.")
        with self.db.transaction():
            row = self.db.one("SELECT runbook, steps_json FROM INCIDENT_RUNBOOK WHERE incident_id = ?", (incident_id,))
            steps = from_json(row["steps_json"], {}) if row and row["runbook"] == runbook_id else {}
            if step is not None:
                steps[step] = bool(done)
            values = {"runbook": runbook_id, "steps_json": to_json(steps), "updated_at": utcnow(), "updated_by": user_email}
            if row:
                self.db.update("INCIDENT_RUNBOOK", values, "incident_id = ?", (incident_id,))
            else:
                self.db.insert("INCIDENT_RUNBOOK", {"incident_id": incident_id, **values})

    def rollback(self, incident_id, user_email):
        """Put the instance's original security groups back and remove the isolation tags."""
        inc = self.get(incident_id)
        if not inc:
            raise IncidentError("Incident not found.")
        if not inc["rollback_available"]:
            raise IncidentError("There is no isolation to roll back for this incident.")
        instance_id = inc["resource_id"]
        ec2 = self.aws.client("ec2")
        reservations = ec2.describe_instances(InstanceIds=[instance_id]).get("Reservations", [])
        if not reservations:
            raise IncidentError("The instance no longer exists.")
        instance = reservations[0]["Instances"][0]
        tags = tags_of(instance)
        original = [g for g in (tags.get("IR-OriginalSGs") or "").split(",") if g]
        if not original:
            raise IncidentError("The instance has no IR-OriginalSGs tag, so the original security groups are unknown.")
        current = [g["GroupId"] for g in instance.get("SecurityGroups", [])]
        ec2.modify_instance_attribute(InstanceId=instance_id, Groups=original)
        ec2.delete_tags(Resources=[instance_id], Tags=[{"Key": "Compromised"}, {"Key": "IR-IsolatedAt"}, {"Key": "IR-OriginalSGs"}])
        with self.db.transaction():
            self.db.execute("UPDATE RESPONSE_ACTION SET rollback_status = 'rolled_back' WHERE incident_id = ? AND action_type = 'quarantine_sg'", (incident_id,))
            _action(self.db, incident_id, "rollback", user_email,
                    f"Restored {', '.join(original)} on {instance_id}. Re-attach it to its Auto Scaling group or target group if needed.",
                    previous_state={"security_groups": current})
            self.db.update("AWS_RESOURCE", {"status": "running"}, "resource_id = ?", (instance_id,))
        return original


def metrics(db, since_days=30):
    """Mean time to detect (event first seen → incident) and to contain (incident → isolation)."""
    rows = db.query(
        "SELECT i.detected_at, i.contained_at, f.first_seen_at FROM INCIDENT i JOIN THREAT_FINDING f ON f.finding_id = i.finding_id "
        "WHERE i.detected_at >= ? AND f.is_sample = 0", (utcnow() - timedelta(days=since_days),))
    detect, contain = [], []
    for r in rows:
        if r["first_seen_at"] and r["detected_at"]:
            detect.append(max(0, (r["detected_at"] - r["first_seen_at"]).total_seconds()))
        if r["contained_at"] and r["detected_at"]:
            contain.append(max(0, (r["contained_at"] - r["detected_at"]).total_seconds()))
    avg = lambda v: round(sum(v) / len(v), 1) if v else None  # noqa: E731
    return {"mttd_seconds": avg(detect), "mttc_seconds": avg(contain), "incidents": len(rows)}
