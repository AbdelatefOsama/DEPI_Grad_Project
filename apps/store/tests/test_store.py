"""NileTech Store tests against a real MySQL/MariaDB (the store user has only the grants it gets on RDS).

    STORE_TEST_DB_PORT=3407 python3 -m unittest discover -s apps/store/tests -v
"""

import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import pymysql  # noqa: E402

import app as store  # noqa: E402

DB = {"host": os.environ.get("STORE_TEST_DB_HOST", "127.0.0.1"), "port": int(os.environ.get("STORE_TEST_DB_PORT", "3407")),
      "user": "store_app", "password": os.environ.get("STORE_TEST_DB_PASSWORD", "test-pass"), "database": "niletech_store"}
GOOD = "Correct-Horse-42"


def config(**over):
    base = {"db_host": DB["host"], "db_port": DB["port"], "db_name": DB["database"], "db_user": DB["user"],
            "db_password": DB["password"], "db_ca": "", "region": "eu-north-1", "secret_key": "test-secret-key", "secure_cookies": True}
    base.update(over)
    return base


def wipe():
    # As an admin: the store user has no DROP grant (same as on RDS).
    conn = pymysql.connect(unix_socket=os.environ.get("STORE_TEST_ADMIN_SOCKET", "/tmp/mdb/s.sock"), user="root",
                           database=DB["database"], autocommit=True)
    with conn.cursor() as cur:
        cur.execute("SET FOREIGN_KEY_CHECKS = 0")
        for table in ("order_items", "orders", "cart_items", "users", "products"):
            cur.execute(f"DROP TABLE IF EXISTS {table}")
        cur.execute("SET FOREIGN_KEY_CHECKS = 1")
    conn.close()


def sql(query, args=()):
    conn = pymysql.connect(**DB, autocommit=True, cursorclass=pymysql.cursors.DictCursor)
    with conn.cursor() as cur:
        cur.execute(query, args)
        rows = cur.fetchall()
    conn.close()
    return rows


class StoreTest(unittest.TestCase):
    def setUp(self):
        wipe()
        self.app = store.create_app(config())
        self.client = self.app.test_client()

    # ---------- helpers
    def get(self, path, client=None):
        return (client or self.client).get("/app" + path, base_url="https://localhost")

    def csrf(self, path="/login", client=None):
        html = self.get(path, client).get_data(as_text=True)
        return re.search(r'name="csrf" value="([^"]+)"', html).group(1)

    def post(self, path, data, client=None, csrf_from=None, follow=False):
        data = dict(data)
        if "csrf" not in data:
            data["csrf"] = self.csrf(csrf_from or path, client)
        return (client or self.client).post("/app" + path, data=data, base_url="https://localhost", follow_redirects=follow)

    def register(self, email="sara@example.com", name="Sara Adel", password=GOOD, client=None):
        return self.post("/register", {"name": name, "email": email, "password": password, "confirm": password}, client)

    def login(self, email="sara@example.com", password=GOOD, client=None):
        return self.post("/login", {"email": email, "password": password}, client)

    # ---------- tests
    def test_catalogue_and_security_headers(self):
        resp = self.get("/")
        html = resp.get_data(as_text=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("NileKey FIDO2 security key", html)
        self.assertEqual(len(sql("SELECT id FROM products")), 6)
        self.assertIn("default-src 'self'", resp.headers["Content-Security-Policy"])
        self.assertIn("script-src 'none'", resp.headers["Content-Security-Policy"])
        self.assertEqual(resp.headers["X-Frame-Options"], "DENY")
        self.assertEqual(self.get("/?category=Service").get_data(as_text=True).count('class="card"'), 2)

    def test_register_policy_and_no_enumeration(self):
        self.assertEqual(self.register(password="short").status_code, 422)
        self.assertEqual(self.register(password="password123").status_code, 422)
        self.assertEqual(self.register(password="sara-sara-sara-1").status_code, 422)  # contains the e-mail name
        first = self.register()
        self.assertEqual(first.status_code, 302)
        again = self.register(name="Someone Else", password="Another-Pass-77")
        self.assertEqual(again.status_code, 302)  # same answer as a new e-mail
        rows = sql("SELECT name, password_hash FROM users")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "Sara Adel")
        self.assertTrue(rows[0]["password_hash"].startswith("scrypt$"))
        self.assertNotIn(GOOD, rows[0]["password_hash"])

    def test_login_generic_error_and_lockout(self):
        self.register()
        unknown = self.login(email="nobody@example.com")
        wrong = self.login(password="Wrong-Pass-123")
        self.assertEqual(unknown.status_code, 401)
        self.assertEqual(wrong.status_code, 401)
        self.assertIn("Wrong e-mail or password.", unknown.get_data(as_text=True))
        self.assertIn("Wrong e-mail or password.", wrong.get_data(as_text=True))
        for _ in range(4):
            self.login(password="Wrong-Pass-123")
        locked = self.login()  # right password, but the account is locked now
        self.assertEqual(locked.status_code, 429)
        sql("UPDATE users SET locked_until = NULL")
        self.assertEqual(self.login().status_code, 302)

    def test_sql_injection_in_login_is_just_a_failed_sign_in(self):
        self.register()
        resp = self.login(email="' OR '1'='1' -- ", password="x' OR '1'='1")
        self.assertEqual(resp.status_code, 401)

    def test_csrf_required(self):
        self.register()
        self.login()
        resp = self.client.post("/app/cart/add", data={"product_id": "1"}, base_url="https://localhost")
        self.assertEqual(resp.status_code, 400)
        resp = self.client.post("/app/cart/add", data={"product_id": "1", "csrf": "forged"}, base_url="https://localhost")
        self.assertEqual(resp.status_code, 400)

    def test_cart_checkout_order_and_stock(self):
        self.register()
        self.login()
        key = sql("SELECT id, stock FROM products WHERE sku = 'NT-KEY-01'")[0]
        self.assertEqual(self.post("/cart/add", {"product_id": key["id"], "qty": "3"}, csrf_from="/cart").status_code, 302)
        self.assertIn("NileKey FIDO2 security key", self.get("/cart").get_data(as_text=True))
        bad = self.post("/checkout", {"ship_name": "Sara", "ship_address": "x", "ship_phone": "abc"})
        self.assertEqual(bad.status_code, 422)
        done = self.post("/checkout", {"ship_name": "Sara Adel", "ship_address": "12 Nile St, Cairo", "ship_phone": "+20 100 123 4567"})
        self.assertEqual(done.status_code, 302)
        order = sql("SELECT * FROM orders")[0]
        self.assertEqual(order["total_cents"], 3 * 145000)
        self.assertEqual(sql("SELECT stock FROM products WHERE id = %s", (key["id"],))[0]["stock"], key["stock"] - 3)
        self.assertEqual(sql("SELECT COUNT(*) AS n FROM cart_items")[0]["n"], 0)
        page = self.get(f"/orders/{order['id']}").get_data(as_text=True)
        self.assertIn("12 Nile St, Cairo", page)

    def test_other_customers_order_is_404(self):
        self.register()
        self.login()
        pid = sql("SELECT id FROM products LIMIT 1")[0]["id"]
        self.post("/cart/add", {"product_id": pid}, csrf_from="/cart")
        self.post("/checkout", {"ship_name": "Sara Adel", "ship_address": "12 Nile St, Cairo", "ship_phone": "01001234567"})
        order_id = sql("SELECT id FROM orders")[0]["id"]
        other = self.app.test_client()
        self.register(email="omar@example.com", name="Omar Samy", password="Second-Strong-77", client=other)
        self.login(email="omar@example.com", password="Second-Strong-77", client=other)
        self.assertEqual(self.get(f"/orders/{order_id}", client=other).status_code, 404)
        self.assertNotIn("Nile St", self.get("/orders", client=other).get_data(as_text=True))

    def test_open_redirect_blocked(self):
        self.register()
        resp = self.client.post("/app/login?next=https://evil.example/", data={"email": "sara@example.com", "password": GOOD,
                                "csrf": self.csrf()}, base_url="https://localhost")
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith("/app/"), resp.headers["Location"])

    def test_session_cookie_flags_and_rotation(self):
        self.register()
        self.get("/login")
        before = self.client.get_cookie("nt_store", domain="localhost", path="/app")
        resp = self.login()
        cookie = resp.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("Secure", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertIn("Path=/app", cookie)
        after = self.client.get_cookie("nt_store", domain="localhost", path="/app")
        self.assertNotEqual(before.value, after.value)

    def test_password_change_signs_out_other_sessions(self):
        self.register()
        self.login()
        other = self.app.test_client()
        self.login(client=other)
        self.assertEqual(self.get("/orders", client=other).status_code, 200)
        resp = self.post("/account", {"current": GOOD, "password": "Brand-New-Pass-9", "confirm": "Brand-New-Pass-9"})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.get("/orders", client=other).status_code, 302)  # sent to sign-in
        self.assertEqual(self.get("/orders").status_code, 200)  # this device stays signed in

    def test_output_is_escaped(self):
        self.register(name="<script>alert(1)</script>", email="x@example.com", password="Escaped-Pass-1")
        self.login(email="x@example.com", password="Escaped-Pass-1")
        html = self.get("/account").get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_pages_need_sign_in(self):
        for path in ("/cart", "/orders", "/account", "/checkout"):
            resp = self.get(path)
            self.assertEqual(resp.status_code, 302, path)
            self.assertIn("/app/login", resp.headers["Location"])

    def test_database_not_ready_gives_503_page(self):
        app = store.create_app(config(db_port=1))
        resp = app.test_client().get("/app/", base_url="https://localhost")
        self.assertEqual(resp.status_code, 503)
        self.assertIn("starting up", resp.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
