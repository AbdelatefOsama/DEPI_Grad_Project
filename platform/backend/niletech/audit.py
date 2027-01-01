"""Platform audit log: every sign-in, denied access and change made on the platform."""

import logging
import re

from .db import utcnow

# Control characters (newlines included) would let a value forge extra lines in the service log or
# break CSV/terminal output; they are replaced before anything is stored or logged.
_CONTROL = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]")


def clean(value, limit):
    return _CONTROL.sub(" ", str(value or ""))[:limit]

log = logging.getLogger("niletech.audit")

ACTIONS = {
    "setup": "Platform setup",
    "sign_in": "Sign-in",
    "sign_out": "Sign-out",
    "mfa": "MFA check",
    "mfa_enrol": "MFA enrolment",
    "password_change": "Password change",
    "access_denied": "Access denied",
    "incident_status": "Incident status",
    "incident_note": "Incident note",
    "incident_rollback": "Isolation rollback",
    "runbook_step": "Runbook step",
    "finding_archive": "Finding archive",
    "simulation": "Response drill",
    "query_run": "Athena query",
    "resource_exclude": "IR-Exclude tag",
    "user_change": "User change",
    "settings_change": "Settings change",
    "report_export": "Report export",
    "rate_limited": "Rate limit",
}


class Audit:
    def __init__(self, db):
        self.db = db

    def record(self, actor, action, target="", outcome="success", detail="", ip=None):
        email = clean(actor if isinstance(actor, str) else (actor or {}).get("email", "unknown"), 254) or "unknown"
        target, detail, ip = clean(target, 255), clean(detail, 4000), clean(ip, 45)
        try:
            self.db.insert("AUDIT_LOG", {
                "at": utcnow(), "actor": email, "action": action, "target": target,
                "outcome": outcome, "detail": detail, "ip": ip,
            })
        except Exception:
            # The audit log must never break the request, but a failure has to be visible in the service log.
            log.exception("could not write audit row %s %s", action, target)
        log.info("audit actor=%r action=%s target=%r outcome=%s ip=%s", email, action, target, outcome, ip)
