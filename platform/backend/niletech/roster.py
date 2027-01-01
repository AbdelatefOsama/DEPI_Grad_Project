"""The platform's user list kept in Terraform (variable platform_users, file users.auto.tfvars).

Terraform writes the list to an SSM parameter (NT_USER_ROSTER_PARAMETER) as JSON:

    [{"email": "mazen@example.com", "name": "Mazen Reda", "role": "admin"}, ...]

The platform reads it at start-up and every few minutes, and makes the accounts match it:
  - a listed e-mail with no account gets one, with the listed role and a temporary password that
    must be changed at the first sign-in (and an authenticator registered). The temporary password
    is written to /var/lib/niletech/initial-passwords (only the service user can read it):
        sudo niletech sync-users      or      sudo cat /var/lib/niletech/initial-passwords
  - a listed account whose name or role differs is updated to the list (the list wins);
  - accounts that are not in the list are left as they are (nothing is ever deleted).

So the accounts and their roles come back by themselves after the infrastructure is destroyed and
re-created; only the passwords and authenticators are new.
"""

import json
import logging
import os
import re
import threading
import time
import uuid

from . import security
from .access import ROLES
from .db import utcnow

log = logging.getLogger("niletech.roster")

ACTOR = "terraform-user-list"
EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
RESYNC_SECONDS = 300


def parse(text):
    """Return (entries, problems). Bad entries are reported and skipped, never fatal."""
    problems, entries, seen = [], [], set()
    try:
        data = json.loads(text or "[]")
    except ValueError:
        return [], ["The user list is not valid JSON."]
    if isinstance(data, dict):
        data = data.get("users", [])
    if not isinstance(data, list):
        return [], ["The user list must be a JSON list."]
    for number, item in enumerate(data, 1):
        if not isinstance(item, dict):
            problems.append(f"Entry {number} is not an object.")
            continue
        email = str(item.get("email", "")).strip().lower()
        name = " ".join(str(item.get("name", "")).split())[:120]
        role = str(item.get("role", "")).strip().lower()
        if not EMAIL.fullmatch(email) or len(email) > 254:
            problems.append(f"Entry {number}: '{email}' is not an e-mail address.")
            continue
        if role not in ROLES:
            problems.append(f"{email}: unknown role '{role}' (use one of {', '.join(ROLES)}).")
            continue
        if email in seen:
            problems.append(f"{email} is listed twice; the first entry is used.")
            continue
        seen.add(email)
        entries.append({"email": email, "name": name or email.split("@")[0], "role": role})
    return entries, problems


class Roster:
    def __init__(self, config, db, aws, audit):
        self.config = config
        self.db = db
        self.aws = aws
        self.audit = audit
        self.parameter = config.user_roster_parameter
        self.passwords_path = os.path.join(config.data_dir, "initial-passwords")
        self.emails = set()
        self.loaded = False
        self.last_sync = 0.0
        self.last_error = ""
        self.problems = []
        self.lock = threading.Lock()

    @property
    def enabled(self):
        return bool(self.parameter)

    def managed(self, email):
        return email in self.emails

    # ---------- reading ----------
    def fetch(self):
        from botocore.exceptions import ClientError

        try:
            reply = self.aws.client("ssm").get_parameter(Name=self.parameter, WithDecryption=True)
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") == "ParameterNotFound":
                return []
            raise
        entries, problems = parse(reply["Parameter"]["Value"])
        self.problems = problems
        for problem in problems:
            log.warning("User list %s: %s", self.parameter, problem)
        return entries

    # ---------- applying ----------
    def sync_if_due(self):
        if self.enabled and time.time() - self.last_sync >= RESYNC_SECONDS:
            return self.sync()
        return None

    def sync(self):
        """Make the accounts match the list. Returns a report, or None when no list is configured."""
        if not self.enabled:
            return None
        with self.lock:
            self.last_sync = time.time()
            try:
                entries = self.fetch()
            except Exception as error:  # noqa: BLE001 - the service keeps running; check and the log show it
                self.last_error = str(error)
                raise
            self.last_error = ""
            report = {"created": [], "updated": [], "skipped": [], "problems": list(self.problems), "count": len(entries)}
            for entry in entries:
                self._apply(entry, report)
            self.emails = {e["email"] for e in entries}
            self.loaded = True
            self._prune_passwords()
            if report["created"] or report["updated"] or report["skipped"]:
                log.info("User list applied: %d created, %d updated, %d skipped",
                         len(report["created"]), len(report["updated"]), len(report["skipped"]))
            return report

    def _apply(self, entry, report):
        email, role, name = entry["email"], entry["role"], entry["name"]
        user = self.db.one("SELECT * FROM PLATFORM_USER WHERE email = ?", (email,))
        now = utcnow()
        if not user:
            temp = security.temporary_password()
            try:
                self.db.insert("PLATFORM_USER", {
                    "user_id": str(uuid.uuid4()), "email": email, "name": name, "role": role, "status": "active",
                    "password_hash": security.hash_password(temp), "must_change_password": 1, "password_changed_at": None,
                    "mfa_secret": None, "mfa_enrolled": 0, "last_totp_step": 0, "failed_attempts": 0, "locked_until": None,
                    "last_login_at": None, "created_at": now, "updated_at": now,
                })
            except Exception as error:  # noqa: BLE001 - e.g. created at the same moment by another process
                report["skipped"].append((email, f"could not create: {error}"))
                return
            self._remember_password(email, temp)
            self.audit.record(ACTOR, "user_change", email, detail=f"Created from the Terraform user list with role {ROLES[role]['label']}")
            report["created"].append(email)
            return
        changes, details = {}, []
        if user["name"] != name:
            changes["name"] = name
            details.append(f"Name → {name}")
        if user["role"] != role:
            if user["role"] == "admin" and user["status"] == "active" and self._active_admins() <= 1:
                report["skipped"].append((email, "is the last active admin; the role was kept"))
                log.warning("User list: %s is the last active admin, not changing the role to %s", email, role)
            else:
                changes["role"] = role
                details.append(f"Role {ROLES[user['role']]['label']} → {ROLES[role]['label']}")
        if not changes:
            return
        changes["updated_at"] = now
        self.db.update("PLATFORM_USER", changes, "user_id = ?", (user["user_id"],))
        if "role" in changes:
            self.db.execute("DELETE FROM USER_SESSION WHERE user_id = ?", (user["user_id"],))  # the new role applies at once
        self.audit.record(ACTOR, "user_change", email, detail="From the Terraform user list: " + " · ".join(details))
        report["updated"].append((email, " · ".join(details)))

    def _active_admins(self):
        return self.db.scalar("SELECT COUNT(*) AS n FROM PLATFORM_USER WHERE role = 'admin' AND status = 'active'") or 0

    # ---------- temporary passwords ----------
    def pending_passwords(self):
        """[(email, temporary password, created)] for accounts that haven't signed in and changed it yet."""
        if not os.path.exists(self.passwords_path):
            return []
        rows = []
        with open(self.passwords_path, encoding="utf-8") as handle:
            for line in handle:
                parts = line.rstrip("\n").split("\t")
                if len(parts) == 3 and not line.startswith("#"):
                    rows.append(tuple(parts))
        return rows

    def _write_passwords(self, rows):
        if not rows:
            if os.path.exists(self.passwords_path):
                os.remove(self.passwords_path)
            return
        os.makedirs(os.path.dirname(self.passwords_path), exist_ok=True)
        tmp = self.passwords_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("# e-mail\ttemporary password (must be changed at the first sign-in)\tcreated (UTC)\n")
            for row in rows:
                handle.write("\t".join(row) + "\n")
        os.replace(tmp, self.passwords_path)

    def _remember_password(self, email, temp):
        rows = [r for r in self.pending_passwords() if r[0] != email]
        rows.append((email, temp, utcnow().strftime("%Y-%m-%d %H:%M")))
        self._write_passwords(rows)

    def _prune_passwords(self):
        """Forget a temporary password once it no longer works (changed at sign-in, or reset by an admin)."""
        rows = self.pending_passwords()
        keep = []
        for email, temp, created in rows:
            user = self.db.one("SELECT password_hash, must_change_password FROM PLATFORM_USER WHERE email = ?", (email,))
            if user and user["must_change_password"] and security.verify_password(temp, user["password_hash"]):
                keep.append((email, temp, created))
        if len(keep) != len(rows):
            self._write_passwords(keep)

    # ---------- status ----------
    def status(self):
        if not self.enabled:
            return {"enabled": False}
        return {"enabled": True, "parameter": self.parameter, "loaded": self.loaded, "count": len(self.emails),
                "error": self.last_error, "problems": self.problems}
