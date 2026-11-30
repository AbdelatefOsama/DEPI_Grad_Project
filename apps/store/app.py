"""NileTech Store: the customer-facing application tier (behind CloudFront + WAF -> ALB -> private EC2).

Accounts, carts and orders live in the `niletech_store` database on the project's RDS instance.
The app connects with IAM database authentication: the instance role may `rds-db:connect` as
`store_app` only, and no database password exists anywhere.

Security controls (OWASP ASVS level 1 in spirit):
- passwords hashed with scrypt (per-user salt); a password policy; constant-time checks;
- account lockout after repeated failures, generic sign-in errors (no user enumeration);
- signed, HttpOnly, Secure, SameSite cookies; session rotation on sign-in; CSRF token on every POST;
- parameterised SQL only; Jinja auto-escaping; a strict Content-Security-Policy; no-store on pages
  that show personal data; every order query is scoped to the signed-in customer (no IDOR);
- security events written as JSON lines to the journal.

Run locally:  STORE_DB_HOST=127.0.0.1 STORE_DB_PASSWORD=... STORE_SECRET_KEY=dev flask --app app run
"""

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import ssl
import sys
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

import pymysql
from flask import Blueprint, Flask, abort, flash, g, redirect, render_template, request, session, url_for

PREFIX = "/app"
MAX_FAILED = 5
LOCK_MINUTES = 15
EMAIL = re.compile(r"[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}")
COMMON_PASSWORDS = {"password", "password1", "password123", "1234567890", "12345678910", "qwertyuiop", "iloveyou12",
                    "admin12345", "welcome123", "letmein123", "niletech123", "p@ssw0rd123", "qwerty12345"}

log = logging.getLogger("store")
logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(message)s")


def event(name, **fields):
    """One JSON line per security event (journald -> CloudWatch when an agent ships it)."""
    ip = client_ip() if request else None
    log.info(json.dumps({"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": name, "ip": ip, **fields}))


def client_ip():
    # CloudFront appends the viewer's address, then the ALB appends CloudFront's: the viewer is second from the end.
    # Anything earlier in the header was supplied by the client and can't be trusted.
    parts = [p.strip() for p in request.headers.get("X-Forwarded-For", "").split(",") if p.strip()]
    return parts[-2] if len(parts) >= 2 else (parts[0] if parts else request.remote_addr)


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def money(cents):
    return f"{cents / 100:,.2f} EGP"


# ------------------------------------------------------------------ passwords
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1


def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    try:
        _, n, r, p, salt, digest = stored.split("$")
        check = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(check.hex(), digest)
    except (ValueError, AttributeError):
        return False


DUMMY_HASH = hash_password(secrets.token_urlsafe(16))  # so an unknown e-mail costs the same time as a wrong password


def password_problem(password, email="", name=""):
    if len(password) < 10:
        return "Use at least 10 characters."
    if len(password) > 128:
        return "Use at most 128 characters."
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS or len(set(password)) < 4:
        return "This password is too easy to guess."
    local = email.split("@")[0].lower()
    if (local and len(local) >= 3 and local in lowered) or (name and len(name) >= 3 and name.lower() in lowered):
        return "Don't use your name or e-mail in the password."
    return None


# ------------------------------------------------------------------ database
SCHEMA = [
    """CREATE TABLE IF NOT EXISTS users (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        email VARCHAR(254) NOT NULL UNIQUE,
        name VARCHAR(120) NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        failed_attempts INT NOT NULL DEFAULT 0,
        locked_until DATETIME NULL,
        session_version INT NOT NULL DEFAULT 1,
        created_at DATETIME NOT NULL,
        last_login_at DATETIME NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS products (
        id INT AUTO_INCREMENT PRIMARY KEY,
        sku VARCHAR(40) NOT NULL UNIQUE,
        name VARCHAR(120) NOT NULL,
        category VARCHAR(40) NOT NULL,
        summary VARCHAR(255) NOT NULL,
        description TEXT NOT NULL,
        price_cents INT NOT NULL,
        stock INT NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS cart_items (
        user_id BIGINT NOT NULL,
        product_id INT NOT NULL,
        qty INT NOT NULL,
        PRIMARY KEY (user_id, product_id),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (product_id) REFERENCES products(id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS orders (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        user_id BIGINT NOT NULL,
        status VARCHAR(20) NOT NULL,
        total_cents INT NOT NULL,
        ship_name VARCHAR(120) NOT NULL,
        ship_address VARCHAR(300) NOT NULL,
        ship_phone VARCHAR(30) NOT NULL,
        created_at DATETIME NOT NULL,
        INDEX (user_id),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS order_items (
        order_id BIGINT NOT NULL,
        product_id INT NOT NULL,
        name VARCHAR(120) NOT NULL,
        unit_price_cents INT NOT NULL,
        qty INT NOT NULL,
        PRIMARY KEY (order_id, product_id),
        FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE,
        FOREIGN KEY (product_id) REFERENCES products(id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
]

PRODUCTS = [
    ("NT-KEY-01", "NileKey FIDO2 security key", "Hardware", "Phishing-resistant sign-in with one touch.",
     "A USB-C and NFC hardware key for passkeys and two-step verification. Works with Google, Microsoft, GitHub and AWS.", 145000, 120),
    ("NT-VPN-12", "NileTech VPN Pro - 12 months", "Software", "Encrypted browsing on up to 5 devices.",
     "WireGuard-based VPN with a no-logs policy, kill switch and servers in Cairo, Frankfurt and Stockholm.", 90000, 1000),
    ("NT-BKP-1T", "Secure Backup 1 TB - 12 months", "Software", "End-to-end encrypted, versioned backups.",
     "Client-side encryption, 30 days of file versions and ransomware roll-back for one computer or server.", 240000, 1000),
    ("NT-AWR-SEAT", "Phishing awareness training (per seat)", "Training", "Six short lessons and a simulated phishing test.",
     "Online course for employees with a monthly simulated phishing campaign and a per-department report.", 35000, 5000),
    ("NT-CSPR", "Cloud security posture review", "Service", "A two-day review of one AWS account against CIS.",
     "Our engineers review IAM, logging, network exposure and data protection, then hand over a prioritised fix list.", 1800000, 20),
    ("NT-PT-WEB", "Web application penetration test - Lite", "Service", "Up to 20 pages tested against OWASP Top 10.",
     "Authenticated and unauthenticated testing, a findings report with evidence and a free re-test within 30 days.", 2500000, 10),
]


class Database:
    def __init__(self, config):
        self.config = config
        self._token = (None, 0.0)

    def _password(self):
        if self.config["db_password"]:
            return self.config["db_password"]
        token, at = self._token
        if not token or time.time() - at > 600:  # IAM auth tokens live 15 minutes
            import boto3
            rds = boto3.client("rds", region_name=self.config["region"])
            token = rds.generate_db_auth_token(DBHostname=self.config["db_host"], Port=self.config["db_port"],
                                               DBUsername=self.config["db_user"], Region=self.config["region"])
            self._token = (token, time.time())
        return token

    def connect(self):
        tls = None
        if self.config["db_ca"]:
            tls = ssl.create_default_context(cafile=self.config["db_ca"])
            tls.check_hostname = True
        return pymysql.connect(host=self.config["db_host"], port=self.config["db_port"], user=self.config["db_user"],
                               password=self._password(), database=self.config["db_name"], charset="utf8mb4",
                               cursorclass=pymysql.cursors.DictCursor, autocommit=False, connect_timeout=10, ssl=tls)

    ready = False

    def init(self):
        if self.ready:
            return
        conn = self.connect()
        try:
            with conn.cursor() as cur:
                for statement in SCHEMA:
                    cur.execute(statement)
                for sku, name, category, summary, description, price, stock in PRODUCTS:
                    cur.execute("INSERT IGNORE INTO products (sku, name, category, summary, description, price_cents, stock) "
                                "VALUES (%s, %s, %s, %s, %s, %s, %s)", (sku, name, category, summary, description, price, stock))
            conn.commit()
            self.ready = True
        finally:
            conn.close()


def db():
    if "db" not in g:
        g.db = g.store.connect()
    return g.db


def one(sql, args=()):
    with db().cursor() as cur:
        cur.execute(sql, args)
        return cur.fetchone()


def query(sql, args=()):
    with db().cursor() as cur:
        cur.execute(sql, args)
        return cur.fetchall()


def execute(sql, args=()):
    with db().cursor() as cur:
        cur.execute(sql, args)
        return cur.lastrowid


# ------------------------------------------------------------------ sessions and CSRF
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def current_user():
    if "user" not in g:
        g.user = None
        uid = session.get("uid")
        store = getattr(g, "store", None)
        if uid and store is not None and store.ready:
            user = one("SELECT id, email, name, session_version, last_login_at FROM users WHERE id = %s", (uid,))
            if user and user["session_version"] == session.get("sv"):
                g.user = user
            else:
                session.clear()
    return g.user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            flash("Please sign in first.", "info")
            return redirect(url_for("store.login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def safe_next(target):
    # Only paths inside the store: no open redirect to another site.
    if target and target.startswith(PREFIX + "/") and not target.startswith("//") and "\\" not in target:
        return target
    return url_for("store.index")


def cart_count():
    user = current_user()
    if not user:
        return 0
    row = one("SELECT COALESCE(SUM(qty), 0) AS n FROM cart_items WHERE user_id = %s", (user["id"],))
    return int(row["n"])


bp = Blueprint("store", __name__, url_prefix=PREFIX)


@bp.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
            event("csrf_rejected", path=request.path)
            abort(400)


# ------------------------------------------------------------------ catalogue
@bp.get("/")
def index():
    category = request.args.get("category", "")
    if category:
        products = query("SELECT * FROM products WHERE category = %s ORDER BY id", (category,))
    else:
        products = query("SELECT * FROM products ORDER BY id")
    categories = [r["category"] for r in query("SELECT DISTINCT category FROM products ORDER BY category")]
    return render_template("index.html", products=products, categories=categories, category=category)


@bp.get("/product/<int:product_id>")
def product(product_id):
    item = one("SELECT * FROM products WHERE id = %s", (product_id,))
    if not item:
        abort(404)
    return render_template("product.html", p=item)


# ------------------------------------------------------------------ accounts
@bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user():
        return redirect(url_for("store.index"))
    form = {"name": "", "email": ""}
    if request.method == "POST":
        name = " ".join(request.form.get("name", "").split())[:120]
        email = request.form.get("email", "").strip().lower()[:254]
        password = request.form.get("password", "")
        form = {"name": name, "email": email}
        problem = None
        if len(name) < 2:
            problem = "Enter your name."
        elif not EMAIL.fullmatch(email):
            problem = "Enter a valid e-mail address."
        elif password != request.form.get("confirm", ""):
            problem = "The two passwords don't match."
        else:
            problem = password_problem(password, email, name)
        if problem:
            flash(problem, "error")
            return render_template("register.html", form=form), 422
        if one("SELECT id FROM users WHERE email = %s", (email,)):
            # Same answer either way, so the form can't be used to find out who has an account.
            event("register_existing_email")
            flash("If this e-mail is new, your account is ready. Please sign in.", "success")
            return redirect(url_for("store.login"))
        execute("INSERT INTO users (email, name, password_hash, created_at) VALUES (%s, %s, %s, %s)",
                (email, name, hash_password(password), utcnow()))
        db().commit()
        event("register", email=email)
        flash("If this e-mail is new, your account is ready. Please sign in.", "success")
        return redirect(url_for("store.login"))
    return render_template("register.html", form=form)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("store.index"))
    email = ""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()[:254]
        password = request.form.get("password", "")
        user = one("SELECT * FROM users WHERE email = %s", (email,))
        now = utcnow()
        if user and user["locked_until"] and user["locked_until"] > now:
            verify_password(password, DUMMY_HASH)
            event("login_locked", email=email)
            flash("Too many failed attempts. Try again later or reset your password.", "error")
            return render_template("login.html", email=email), 429
        if not user or not verify_password(password, user["password_hash"] if user else DUMMY_HASH):
            if user:
                failed = user["failed_attempts"] + 1
                locked = now + timedelta(minutes=LOCK_MINUTES) if failed >= MAX_FAILED else None
                execute("UPDATE users SET failed_attempts = %s, locked_until = %s WHERE id = %s",
                        (0 if locked else failed, locked, user["id"]))
                db().commit()
                event("account_locked" if locked else "login_failed", email=email, attempts=failed)
            else:
                event("login_failed", email=email, attempts=None)
            flash("Wrong e-mail or password.", "error")
            return render_template("login.html", email=email), 401
        execute("UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = %s WHERE id = %s", (now, user["id"]))
        db().commit()
        target = safe_next(request.args.get("next"))
        session.clear()  # new session on sign-in (no fixation)
        session.permanent = True
        session.update(uid=user["id"], sv=user["session_version"], csrf=secrets.token_urlsafe(32))
        event("login_success", email=email)
        return redirect(target)
    return render_template("login.html", email=email)


@bp.post("/logout")
def logout():
    user = current_user()
    if user:
        event("logout", email=user["email"])
    session.clear()
    flash("You are signed out.", "info")
    return redirect(url_for("store.index"))


@bp.route("/account", methods=["GET", "POST"])
@login_required
def account():
    user = current_user()
    if request.method == "POST":
        row = one("SELECT password_hash FROM users WHERE id = %s", (user["id"],))
        if not verify_password(request.form.get("current", ""), row["password_hash"]):
            event("password_change_failed", email=user["email"])
            flash("Your current password is wrong.", "error")
            return render_template("account.html"), 401
        new = request.form.get("password", "")
        problem = password_problem(new, user["email"], user["name"])
        if not problem and new != request.form.get("confirm", ""):
            problem = "The two passwords don't match."
        if problem:
            flash(problem, "error")
            return render_template("account.html"), 422
        # Bumping the version signs out every other session of this account.
        execute("UPDATE users SET password_hash = %s, session_version = session_version + 1 WHERE id = %s",
                (hash_password(new), user["id"]))
        db().commit()
        session["sv"] = user["session_version"] + 1
        event("password_changed", email=user["email"])
        flash("Password changed. Other devices were signed out.", "success")
        return redirect(url_for("store.account"))
    return render_template("account.html")


# ------------------------------------------------------------------ cart and orders
@bp.post("/cart/add")
@login_required
def cart_add():
    user = current_user()
    try:
        product_id = int(request.form.get("product_id", ""))
        qty = max(1, min(int(request.form.get("qty", "1")), 20))
    except ValueError:
        abort(400)
    item = one("SELECT id, name, stock FROM products WHERE id = %s", (product_id,))
    if not item:
        abort(404)
    execute("INSERT INTO cart_items (user_id, product_id, qty) VALUES (%s, %s, %s) "
            "ON DUPLICATE KEY UPDATE qty = LEAST(qty + VALUES(qty), 20)", (user["id"], product_id, qty))
    db().commit()
    flash(f"Added {item['name']} to your cart.", "success")
    return redirect(url_for("store.cart"))


@bp.post("/cart/update")
@login_required
def cart_update():
    user = current_user()
    try:
        product_id = int(request.form.get("product_id", ""))
        qty = int(request.form.get("qty", "0"))
    except ValueError:
        abort(400)
    if qty <= 0:
        execute("DELETE FROM cart_items WHERE user_id = %s AND product_id = %s", (user["id"], product_id))
    else:
        execute("UPDATE cart_items SET qty = %s WHERE user_id = %s AND product_id = %s", (min(qty, 20), user["id"], product_id))
    db().commit()
    return redirect(url_for("store.cart"))


def cart_lines(user_id):
    lines = query("SELECT c.product_id, c.qty, p.name, p.price_cents, p.stock FROM cart_items c "
                  "JOIN products p ON p.id = c.product_id WHERE c.user_id = %s ORDER BY p.id", (user_id,))
    total = sum(line["qty"] * line["price_cents"] for line in lines)
    return lines, total


@bp.get("/cart")
@login_required
def cart():
    lines, total = cart_lines(current_user()["id"])
    return render_template("cart.html", lines=lines, total=total)


@bp.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    user = current_user()
    lines, total = cart_lines(user["id"])
    if not lines:
        flash("Your cart is empty.", "info")
        return redirect(url_for("store.index"))
    form = {"ship_name": user["name"], "ship_address": "", "ship_phone": ""}
    if request.method == "POST":
        form = {k: " ".join(request.form.get(k, "").split()) for k in form}
        if len(form["ship_name"]) < 2 or len(form["ship_address"]) < 8 or not re.fullmatch(r"\+?[0-9 ]{8,20}", form["ship_phone"]):
            flash("Enter a name, a full address and a phone number (digits only).", "error")
            return render_template("checkout.html", lines=lines, total=total, form=form), 422
        conn = db()
        with conn.cursor() as cur:
            # Lock the products so two checkouts can't both take the last item.
            cur.execute("SELECT p.id, p.name, p.price_cents, p.stock, c.qty FROM cart_items c JOIN products p ON p.id = c.product_id "
                        "WHERE c.user_id = %s FOR UPDATE", (user["id"],))
            locked = cur.fetchall()
            short = [r["name"] for r in locked if r["qty"] > r["stock"]]
            if short:
                conn.rollback()
                flash("Not enough stock for: " + ", ".join(short), "error")
                return redirect(url_for("store.cart"))
            total = sum(r["qty"] * r["price_cents"] for r in locked)
            cur.execute("INSERT INTO orders (user_id, status, total_cents, ship_name, ship_address, ship_phone, created_at) "
                        "VALUES (%s, 'placed', %s, %s, %s, %s, %s)",
                        (user["id"], total, form["ship_name"][:120], form["ship_address"][:300], form["ship_phone"][:30], utcnow()))
            order_id = cur.lastrowid
            for r in locked:
                cur.execute("INSERT INTO order_items (order_id, product_id, name, unit_price_cents, qty) VALUES (%s, %s, %s, %s, %s)",
                            (order_id, r["id"], r["name"], r["price_cents"], r["qty"]))
                cur.execute("UPDATE products SET stock = stock - %s WHERE id = %s", (r["qty"], r["id"]))
            cur.execute("DELETE FROM cart_items WHERE user_id = %s", (user["id"],))
        conn.commit()
        event("order_placed", email=user["email"], order_id=order_id, total_cents=total)
        flash(f"Order #{order_id} placed. This is a demo store: no payment is taken.", "success")
        return redirect(url_for("store.order", order_id=order_id))
    return render_template("checkout.html", lines=lines, total=total, form=form)


@bp.get("/orders")
@login_required
def orders():
    rows = query("SELECT id, status, total_cents, created_at FROM orders WHERE user_id = %s ORDER BY id DESC", (current_user()["id"],))
    return render_template("orders.html", orders=rows)


@bp.get("/orders/<int:order_id>")
@login_required
def order(order_id):
    # Scoped to the signed-in customer: another customer's order number gives 404, not their data.
    row = one("SELECT * FROM orders WHERE id = %s AND user_id = %s", (order_id, current_user()["id"]))
    if not row:
        abort(404)
    items = query("SELECT * FROM order_items WHERE order_id = %s ORDER BY product_id", (order_id,))
    return render_template("order.html", o=row, items=items)


# ------------------------------------------------------------------ app factory
def create_app(config=None):
    env = os.environ.get
    config = config or {
        "db_host": env("STORE_DB_HOST", "127.0.0.1"), "db_port": int(env("STORE_DB_PORT", "3306")),
        "db_name": env("STORE_DB_NAME", "niletech_store"), "db_user": env("STORE_DB_USER", "store_app"),
        "db_password": env("STORE_DB_PASSWORD", ""), "db_ca": env("STORE_DB_CA", ""),
        "region": env("AWS_REGION", "eu-north-1"), "secret_key": env("STORE_SECRET_KEY", ""),
        "secure_cookies": env("STORE_SECURE_COOKIES", "true") != "false",
    }
    if not config["secret_key"] and env("STORE_SECRET_PARAMETER"):
        # Read from SSM Parameter Store at start-up, so the key is never written to disk on the server.
        import boto3
        ssm = boto3.client("ssm", region_name=config["region"])
        config["secret_key"] = ssm.get_parameter(Name=env("STORE_SECRET_PARAMETER"), WithDecryption=True)["Parameter"]["Value"]
    if not config["secret_key"]:
        raise SystemExit("STORE_SECRET_KEY or STORE_SECRET_PARAMETER is required")
    app = Flask(__name__, static_url_path=PREFIX + "/static")
    app.config.update(
        SECRET_KEY=config["secret_key"], SESSION_COOKIE_NAME="nt_store", SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=config["secure_cookies"], SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_PATH=PREFIX,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8), MAX_CONTENT_LENGTH=64 * 1024,
    )
    store = Database(config)
    app.extensions["store_db"] = store
    app.register_blueprint(bp)
    app.jinja_env.globals.update(csrf_token=csrf_token, current_user=current_user, cart_count=cart_count, money=money)

    @app.before_request
    def attach():
        g.store = store
        if request.endpoint == "static":
            return None
        if not store.ready:
            # The platform creates the store's database user at its first boot; until then, say so politely.
            try:
                store.init()
            except Exception as error:  # noqa: BLE001
                print(f"store database not ready: {error}", file=sys.stderr, flush=True)
                abort(503)
        return None

    @app.teardown_appcontext
    def close(_):
        conn = g.pop("db", None)
        if conn:
            try:
                conn.rollback()
            finally:
                conn.close()

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'none'; "
                                                  "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if session.get("uid") or request.path.startswith(PREFIX + "/login") or request.path.startswith(PREFIX + "/register"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(400)
    @app.errorhandler(404)
    @app.errorhandler(413)
    @app.errorhandler(500)
    @app.errorhandler(503)
    def error(err):
        code = getattr(err, "code", 500) or 500
        messages = {400: "That request couldn't be processed. Reload the page and try again.",
                    404: "We couldn't find that page.", 413: "That request is too large.",
                    500: "Something went wrong on our side. Please try again.",
                    503: "The store is starting up. Please try again in a minute."}
        return render_template("error.html", code=code, message=messages.get(code, messages[500])), code

    return app


def wsgi():
    """gunicorn entry point (gunicorn 'app:wsgi()')."""
    return create_app()
