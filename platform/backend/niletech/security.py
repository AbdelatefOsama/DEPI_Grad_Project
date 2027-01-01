"""Passwords (PBKDF2-SHA256), TOTP (RFC 6238) and random tokens."""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

PBKDF2_ITERATIONS = 600_000
TOTP_STEP = 30
TOTP_DIGITS = 6
ISSUER = "NileTech Cloud Security"

COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456789012", "qwertyuiop12", "letmein12345",
    "welcome12345", "admin1234567", "niletech1234", "changeme1234", "iloveyou1234", "p@ssw0rd1234",
}


# ---------- passwords ----------
def hash_password(password, iterations=None):
    iterations = iterations or PBKDF2_ITERATIONS
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations, base64.b64encode(salt).decode(), base64.b64encode(digest).decode())


def verify_password(password, stored):
    try:
        algorithm, iterations, salt, digest = stored.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), base64.b64decode(salt), int(iterations))
        return hmac.compare_digest(candidate, base64.b64decode(digest))
    except (ValueError, AttributeError):
        return False


# A fixed hash used to spend the same time on unknown accounts as on real ones.
DUMMY_HASH = hash_password("timing-equaliser-not-a-real-password", 600_000)


def password_problem(password, email="", name=""):
    """Return why a password is not acceptable, or None."""
    if not isinstance(password, str) or len(password) < 12:
        return "Use at least 12 characters."
    if len(password) > 128:
        return "Use at most 128 characters."
    classes = sum([
        any(c.islower() for c in password), any(c.isupper() for c in password),
        any(c.isdigit() for c in password), any(not c.isalnum() for c in password),
    ])
    if classes < 3:
        return "Mix at least three of: lower-case letters, upper-case letters, digits, symbols."
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        return "This password is too common."
    local = (email or "").split("@")[0].lower()
    if local and len(local) >= 4 and local in lowered:
        return "Don't use your e-mail name in the password."
    for part in (name or "").lower().split():
        if len(part) >= 4 and part in lowered:
            return "Don't use your name in the password."
    return None


def temporary_password():
    """A random password that meets the policy; the user must change it at first sign-in."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    core = "".join(secrets.choice(alphabet) for _ in range(14))
    return f"{core[:5]}-{core[5:10]}-{core[10:]}#{secrets.randbelow(90) + 10}"


# ---------- TOTP ----------
def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _decode_secret(secret):
    padded = secret.upper() + "=" * (-len(secret) % 8)
    return base64.b32decode(padded)


def hotp(secret, counter):
    digest = hmac.new(_decode_secret(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** TOTP_DIGITS)
    return str(code).zfill(TOTP_DIGITS)


def totp(secret, at=None):
    return hotp(secret, int((at if at is not None else time.time()) // TOTP_STEP))


def verify_totp(secret, code, last_step=0, at=None):
    """Return the matched time step (to block replays), or None. Allows one step of clock drift."""
    code = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(code) != TOTP_DIGITS or not secret:
        return None
    current = int((at if at is not None else time.time()) // TOTP_STEP)
    for step in (current - 1, current, current + 1):
        if step > last_step and hmac.compare_digest(hotp(secret, step), code):
            return step
    return None


def otpauth_uri(secret, email):
    label = quote(f"{ISSUER}:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(ISSUER)}&algorithm=SHA1&digits=6&period=30"


# ---------- tokens ----------
def new_token():
    return secrets.token_urlsafe(32)


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
