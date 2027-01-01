"""Sign-in, sessions and first-run setup.

Flow: e-mail + password → (change temporary password) → (register authenticator) → TOTP code → session.
Sessions are random tokens in an HttpOnly, SameSite=Strict cookie; only their SHA-256 is stored.
"""

import hmac
import logging
import os
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import timedelta

from . import security
from .access import can, can_open, pages_for, actions_for, ROLES
from .db import utcnow
from .server import HttpError

log = logging.getLogger("niletech.auth")

COOKIE = "nt_session"
SECURE_COOKIE = "__Host-nt_session"  # __Host-: Secure, Path=/, no Domain — can't be set by a sibling host or over HTTP
PENDING_MINUTES = 10
MAX_FAILURES = 5
LOCK_MINUTES = 15
IP_WINDOW = 300
IP_MAX_ATTEMPTS = 30
USER_REQUESTS_PER_MINUTE = 300  # any signed-in user, all routes together


class RateLimiter:
    def __init__(self, limit, window):
        self.limit, self.window = limit, window
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def hit(self, key):
        now = time.monotonic()
        with self.lock:
            queue = self.hits[key]
            while queue and now - queue[0] > self.window:
                queue.popleft()
            queue.append(now)
            return len(queue) <= self.limit


class Auth:
    def __init__(self, config, db, audit, settings):
        self.config, self.db, self.audit, self.settings = config, db, audit, settings
        self.ip_limiter = RateLimiter(IP_MAX_ATTEMPTS, IP_WINDOW)
        self.setup_token_path = os.path.join(config.data_dir, "setup-token")
        self.cookie = SECURE_COOKIE if config.cookie_secure else COOKIE
        self.limiters = {}
        self.limiters_lock = threading.Lock()

    def rate_ok(self, key, limit):
        """Sliding-window limit (requests, seconds) for one key, e.g. a user and a route."""
        with self.limiters_lock:
            limiter = self.limiters.get(limit)
            if limiter is None:
                limiter = self.limiters[limit] = RateLimiter(*limit)
        return limiter.hit(key)

    # ---------- first-run setup ----------
    def needs_setup(self):
        # No active admin yet. Usually that means no account at all; with a Terraform user list that names
        # no admin, the listed accounts exist but someone still has to create the first admin.
        return not self.db.scalar("SELECT COUNT(*) AS n FROM PLATFORM_USER WHERE role = 'admin' AND status = 'active'")

    def ensure_setup_token(self):
        """Create a one-time setup token while no user exists. Read it on the server:
        sudo cat /var/lib/niletech/setup-token"""
        if not self.needs_setup():
            if os.path.exists(self.setup_token_path):
                os.remove(self.setup_token_path)
            return None
        if os.path.exists(self.setup_token_path):
            with open(self.setup_token_path, encoding="utf-8") as handle:
                return handle.read().strip()
        os.makedirs(os.path.dirname(self.setup_token_path), exist_ok=True)
        token = security.new_token()[:24]
        fd = os.open(self.setup_token_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(token + "\n")
        log.warning("No admin account yet. Setup token written to %s", self.setup_token_path)
        return token

    def setup(self, request, data):
        if not self.needs_setup():
            raise HttpError(409, "The platform is already set up. Sign in instead.", "already_setup")
        if not self.ip_limiter.hit(f"setup:{request.ip}"):
            raise HttpError(429, "Too many attempts. Wait a few minutes and try again.")
        expected = self.ensure_setup_token() or ""
        given = str(data.get("token", "")).strip()
        if not given or not hmac.compare_digest(given, expected):
            self.audit.record("unknown", "setup", "platform", "denied", "Wrong setup token", request.ip)
            raise HttpError(403, "The setup token is not correct. Read it on the server: sudo cat /var/lib/niletech/setup-token", "bad_token")
        name, email, password = _clean_name(data.get("name")), _clean_email(data.get("email")), data.get("password") or ""
        problem = security.password_problem(password, email, name)
        if problem:
            raise HttpError(422, problem, extra={"field": "password"})
        if self.db.one("SELECT user_id FROM PLATFORM_USER WHERE email = ?", (email,)):
            raise HttpError(422, "An account with this e-mail already exists. Use another e-mail for the first admin.", extra={"field": "email"})
        now = utcnow()
        user = {
            "user_id": str(uuid.uuid4()), "email": email, "name": name, "role": "admin", "status": "active",
            "password_hash": security.hash_password(password), "must_change_password": 0, "password_changed_at": now,
            "mfa_secret": None, "mfa_enrolled": 0, "last_totp_step": 0, "failed_attempts": 0,
            "locked_until": None, "last_login_at": None, "created_at": now, "updated_at": now,
        }
        self.db.insert("PLATFORM_USER", user)
        if os.path.exists(self.setup_token_path):
            os.remove(self.setup_token_path)
        self.audit.record(email, "setup", "platform", "success", "First admin account created", request.ip)

    # ---------- sessions ----------
    def _new_session(self, user, stage, request, minutes):
        token = security.new_token()
        now = utcnow()
        self.db.insert("USER_SESSION", {
            "token_hash": security.token_hash(token), "user_id": user["user_id"], "stage": stage, "pending_secret": None,
            "created_at": now, "last_seen_at": now, "expires_at": now + timedelta(minutes=minutes),
            "ip": request.ip, "user_agent": request.user_agent,
        })
        return token

    def _drop_session(self, request):
        if request.session:
            self.db.execute("DELETE FROM USER_SESSION WHERE token_hash = ?", (request.session["token_hash"],))

    def _set_cookie(self, response, token):
        response.set_cookie(self.cookie, token, max_age=self.config.session_hours * 3600, secure=self.config.cookie_secure)

    def load(self, request):
        token = request.cookies.get(self.cookie)
        if not token:
            return None
        session = self.db.one("SELECT * FROM USER_SESSION WHERE token_hash = ?", (security.token_hash(token),))
        if not session:
            return None
        now = utcnow()
        idle = timedelta(minutes=int(self.settings.get("idle_minutes") or 30))
        if session["expires_at"] < now or (session["stage"] == "active" and now - session["last_seen_at"] > idle):
            self.db.execute("DELETE FROM USER_SESSION WHERE token_hash = ?", (session["token_hash"],))
            return None
        user = self.db.one("SELECT * FROM PLATFORM_USER WHERE user_id = ?", (session["user_id"],))
        if not user or user["status"] != "active":
            self.db.execute("DELETE FROM USER_SESSION WHERE user_id = ?", (session["user_id"],))
            return None
        # Background polling (?passive=1) must not keep an idle session alive.
        if session["stage"] == "active" and request.query.get("passive") != "1" and (now - session["last_seen_at"]).total_seconds() > 60:
            self.db.update("USER_SESSION", {"last_seen_at": now}, "token_hash = ?", (session["token_hash"],))
        request.session, request.user = session, user
        return session

    def authenticate(self, request, level):
        session = self.load(request)
        if level == "public":
            return
        if not session:
            raise HttpError(401, "Your session has ended. Sign in again.")
        if level == "user":
            if session["stage"] != "active":
                raise HttpError(401, "Finish signing in first.", "sign_in_incomplete", {"stage": session["stage"]})
            return
        # level is a pending stage, e.g. "stage:mfa"
        allowed = level.split(":", 1)[1].split(",")
        if session["stage"] not in allowed:
            raise HttpError(409, "This sign-in step doesn't apply right now.", "wrong_stage", {"stage": session["stage"]})

    def authorize(self, request, route):
        role = request.user["role"]
        uid = request.user["user_id"]
        if not self.rate_ok(f"all:{uid}", (USER_REQUESTS_PER_MINUTE, 60)):
            raise HttpError(429, "Too many requests. Slow down and try again in a minute.")
        if route.page and not can_open(role, route.page):
            self.audit.record(request.user, "access_denied", f"/api{request.path[4:]}", "denied",
                              f"Role {ROLES[role]['label']} cannot open {route.page}", request.ip)
            raise HttpError(403, "Your account doesn't have access to this.")
        if route.action and not can(role, route.action):
            self.audit.record(request.user, "access_denied", route.action, "denied",
                              f"Role {ROLES[role]['label']} cannot {route.action}", request.ip)
            raise HttpError(403, "Your account isn't allowed to do this.")
        if route.limit and not self.rate_ok(f"{route.method} {route.regex.pattern}:{uid}", route.limit):
            self.audit.record(request.user, "rate_limited", f"{route.method} {request.path}", "denied",
                              f"More than {route.limit[0]} requests in {route.limit[1]} s", request.ip)
            raise HttpError(429, f"You can do this at most {route.limit[0]} times in {route.limit[1] // 60 or 1} minute(s). Wait and try again.")

    # ---------- sign-in steps ----------
    def _next_stage(self, user):
        if user["must_change_password"]:
            return "change_password"
        if not user["mfa_enrolled"]:
            return "enrol"
        return "mfa"

    # Failed attempts are counted per account across the password and MFA steps, and reset only by a
    # complete sign-in. An attempt is *reserved* (counted) before the password or code is checked, in one
    # atomic UPDATE, so parallel requests can't get more than MAX_FAILURES guesses before the lock.
    def _reserve_attempt(self, user, request):
        now = utcnow()
        reserved = self.db.execute(
            "UPDATE PLATFORM_USER SET failed_attempts = failed_attempts + 1 "
            "WHERE user_id = ? AND failed_attempts < ? AND (locked_until IS NULL OR locked_until <= ?)",
            (user["user_id"], MAX_FAILURES, now)).rowcount
        if reserved != 1:
            raise HttpError(423, "Too many failed attempts. Try again later or ask an admin to unlock the account.", "locked")

    def _release_attempt(self, user):
        """The reserved attempt succeeded (password step): give it back, keep earlier failures counted."""
        self.db.execute("UPDATE PLATFORM_USER SET failed_attempts = failed_attempts - 1 WHERE user_id = ? AND failed_attempts > 0",
                        (user["user_id"],))

    def _fail(self, user, email, request, kind):
        if not user:
            self.audit.record(email or "unknown", "sign_in", "platform", "failed", "Unknown account", request.ip)
            raise HttpError(401, "The e-mail or password is incorrect.", "invalid_credentials")
        now = utcnow()
        locked = self.db.execute(
            "UPDATE PLATFORM_USER SET failed_attempts = 0, locked_until = ?, updated_at = ? WHERE user_id = ? AND failed_attempts >= ?",
            (now + timedelta(minutes=LOCK_MINUTES), now, user["user_id"], MAX_FAILURES)).rowcount == 1
        if locked:
            self.db.execute("DELETE FROM USER_SESSION WHERE user_id = ? AND stage <> 'active'", (user["user_id"],))
        failures = self.db.scalar("SELECT failed_attempts AS n FROM PLATFORM_USER WHERE user_id = ?", (user["user_id"],)) or 0
        what = "Wrong MFA code" if kind == "mfa" else "Wrong password"
        self.audit.record(user["email"], "mfa" if kind == "mfa" else "sign_in", "platform", "failed",
                          f"{what} · account locked for {LOCK_MINUTES} minutes" if locked else f"{what} ({failures} of {MAX_FAILURES})", request.ip)
        if locked:
            raise HttpError(423, f"Too many failed attempts. The account is locked for {LOCK_MINUTES} minutes.", "locked")
        if kind == "mfa":
            raise HttpError(401, "That code is not valid. Check the time on your phone and try the newest code.", "invalid_code")
        raise HttpError(401, "The e-mail or password is incorrect.", "invalid_credentials")

    def _limit(self, request, step):
        if not self.ip_limiter.hit(f"{step}:{request.ip}"):
            raise HttpError(429, "Too many attempts from this address. Wait a few minutes.")

    def _check_usable(self, user, request):
        if user["status"] != "active":
            self.audit.record(user["email"], "sign_in", "platform", "denied", "Account disabled", request.ip)
            raise HttpError(403, "This account is disabled. Contact a platform admin.", "disabled")

    def login(self, request, response, data):
        self._limit(request, "login")
        email = _clean_email(data.get("email"), strict=False)
        password = str(data.get("password") or "")[:1024]
        user = self.db.one("SELECT * FROM PLATFORM_USER WHERE email = ?", (email,)) if email else None
        if not user:
            security.verify_password(password, security.DUMMY_HASH)  # same time as a real check
            self._fail(None, email, request, "password")
        self._reserve_attempt(user, request)
        if not security.verify_password(password, user["password_hash"]):
            self._fail(user, email, request, "password")
        self._release_attempt(user)
        # Only someone who knows the password learns that the account is disabled.
        self._check_usable(user, request)
        self._drop_session(request)
        stage = self._next_stage(user)
        self._set_cookie(response, self._new_session(user, stage, request, PENDING_MINUTES))
        return stage

    def change_password(self, request, response, data):
        user = request.user
        self._limit(request, "password")
        if request.session["stage"] == "active":
            if not self.ip_limiter.hit(f"password-user:{user['user_id']}"):
                raise HttpError(429, "Too many attempts. Wait a few minutes.")
            if not security.verify_password(str(data.get("current") or "")[:1024], user["password_hash"]):
                self.audit.record(user, "password_change", "platform", "failed", "Wrong current password", request.ip)
                raise HttpError(422, "The current password is not correct.", extra={"field": "current"})
        new = data.get("password") or ""
        problem = security.password_problem(new, user["email"], user["name"])
        if problem:
            raise HttpError(422, problem, extra={"field": "password"})
        if security.verify_password(new, user["password_hash"]):
            raise HttpError(422, "Choose a password you haven't used here before.", extra={"field": "password"})
        now = utcnow()
        self.db.update("PLATFORM_USER", {"password_hash": security.hash_password(new), "must_change_password": 0,
                                         "password_changed_at": now, "updated_at": now}, "user_id = ?", (user["user_id"],))
        self.audit.record(user, "password_change", "platform", "success", "Password changed", request.ip)
        if request.session["stage"] == "active":
            # Sign out every other session of this user.
            self.db.execute("DELETE FROM USER_SESSION WHERE user_id = ? AND token_hash <> ?", (user["user_id"], request.session["token_hash"]))
            return "active"
        user["must_change_password"] = 0
        stage = self._next_stage(user)
        self.db.update("USER_SESSION", {"stage": stage}, "token_hash = ?", (request.session["token_hash"],))
        return stage

    def enrol_start(self, request):
        secret = request.session["pending_secret"]
        if not secret:
            secret = security.new_totp_secret()
            self.db.update("USER_SESSION", {"pending_secret": secret}, "token_hash = ?", (request.session["token_hash"],))
        return {"secret": secret, "uri": security.otpauth_uri(secret, request.user["email"]), "issuer": security.ISSUER, "account": request.user["email"]}

    def enrol_finish(self, request, response, data):
        user, session = request.user, request.session
        self._limit(request, "mfa")
        self._check_usable(user, request)
        self._reserve_attempt(user, request)
        step = security.verify_totp(session["pending_secret"], data.get("code"))
        if step is None:
            self._fail(user, user["email"], request, "mfa")
        self.db.update("PLATFORM_USER", {"mfa_secret": session["pending_secret"], "mfa_enrolled": 1, "last_totp_step": step,
                                         "updated_at": utcnow()}, "user_id = ?", (user["user_id"],))
        self.audit.record(user, "mfa_enrol", "platform", "success", "Authenticator app registered", request.ip)
        self._activate(request, response, user, "Password + new authenticator")

    def verify_mfa(self, request, response, data):
        user = request.user
        self._limit(request, "mfa")
        self._check_usable(user, request)
        self._reserve_attempt(user, request)
        step = security.verify_totp(user["mfa_secret"], data.get("code"), user["last_totp_step"] or 0)
        # Claim the time step atomically: of two requests with the same code, only one can succeed.
        if step is None or self.db.execute(
                "UPDATE PLATFORM_USER SET last_totp_step = ? WHERE user_id = ? AND last_totp_step < ?",
                (step, user["user_id"], step)).rowcount != 1:
            self._fail(user, user["email"], request, "mfa")
        self._activate(request, response, user, "Password + MFA")

    def _activate(self, request, response, user, how):
        self._drop_session(request)  # new token after authentication (no session fixation)
        now = utcnow()
        self.db.update("PLATFORM_USER", {"failed_attempts": 0, "locked_until": None, "last_login_at": now, "updated_at": now},
                       "user_id = ?", (user["user_id"],))
        self._set_cookie(response, self._new_session(user, "active", request, self.config.session_hours * 60))
        self.db.execute("DELETE FROM USER_SESSION WHERE expires_at < ?", (now,))
        self.audit.record(user, "sign_in", "platform", "success", how, request.ip)

    def logout(self, request, response, reason="Signed out"):
        if request.session:
            if request.session["stage"] == "active":
                self.audit.record(request.user, "sign_out", "platform", "success", reason, request.ip)
            self._drop_session(request)
        response.clear_cookie(self.cookie, secure=self.config.cookie_secure)

    def me(self, request):
        user = request.user
        return {
            "user": public_user(user),
            "pages": pages_for(user["role"]),
            "actions": actions_for(user["role"]),
            "idle_minutes": int(self.settings.get("idle_minutes") or 30),
            "detection": self.config.detection,
        }


def public_user(user):
    return {
        "user_id": user["user_id"], "email": user["email"], "name": user["name"], "role": user["role"],
        "role_label": ROLES[user["role"]]["label"],
    }


def _clean_email(value, strict=True):
    email = str(value or "").strip().lower()
    if not strict:
        return email[:254]
    import re

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(email) > 254:
        raise HttpError(422, "Enter a valid e-mail address.", extra={"field": "email"})
    return email


def _clean_name(value):
    name = " ".join(str(value or "").split())
    if not 2 <= len(name) <= 120:
        raise HttpError(422, "Enter the person's full name.", extra={"field": "name"})
    return name


clean_email = _clean_email
clean_name = _clean_name
