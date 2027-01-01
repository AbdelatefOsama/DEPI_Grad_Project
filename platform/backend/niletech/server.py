"""A small HTTP/JSON framework on the standard library.

nginx terminates client connections and forwards /api/ to this service on 127.0.0.1,
so the service never faces the network directly.
"""

import json
import logging
import mimetypes
import os
import re
import traceback
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

log = logging.getLogger("niletech.http")

MAX_BODY = 64 * 1024
STATE_CHANGING = ("POST", "PUT", "PATCH", "DELETE")


class HttpError(Exception):
    def __init__(self, status, message, code=None, extra=None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code or {400: "bad_request", 401: "unauthenticated", 403: "forbidden", 404: "not_found",
                             409: "conflict", 422: "invalid", 429: "too_many_requests"}.get(status, "error")
        self.extra = extra or {}


class Request:
    def __init__(self, method, path, query, headers, body, ip):
        self.method = method
        self.path = path
        self.query = {k: v[0] for k, v in query.items()}
        self.headers = headers
        self.body = body
        self.ip = ip
        self.params = {}
        self.user = None
        self.session = None
        self.cookies = {}
        raw = headers.get("Cookie")
        if raw:
            jar = SimpleCookie()
            try:
                jar.load(raw)
                self.cookies = {k: m.value for k, m in jar.items()}
            except Exception:
                self.cookies = {}

    @property
    def user_agent(self):
        return (self.headers.get("User-Agent") or "")[:255]

    def json(self):
        if not self.body:
            return {}
        try:
            data = json.loads(self.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise HttpError(400, "The request body is not valid JSON.")
        if not isinstance(data, dict):
            raise HttpError(400, "The request body must be a JSON object.")
        return data


class Response:
    def __init__(self, body=None, status=200, content_type="application/json", headers=None):
        self.body = body
        self.status = status
        self.content_type = content_type
        self.headers = headers or {}
        self.cookies = []

    def set_cookie(self, name, value, max_age=None, secure=False, http_only=True, path="/"):
        parts = [f"{name}={value}", f"Path={path}", "SameSite=Strict"]
        if http_only:
            parts.append("HttpOnly")
        if secure:
            parts.append("Secure")
        if max_age is not None:
            parts.append(f"Max-Age={int(max_age)}")
        self.cookies.append("; ".join(parts))

    def clear_cookie(self, name, secure=False):
        self.set_cookie(name, "", max_age=0, secure=secure)

    def encode(self):
        if self.body is None:
            return b""
        if isinstance(self.body, bytes):
            return self.body
        if isinstance(self.body, str):
            return self.body.encode("utf-8")
        return json.dumps(self.body, default=_json_default, separators=(",", ":")).encode("utf-8")


def _json_default(value):
    from datetime import date, datetime
    from decimal import Decimal

    if isinstance(value, datetime):
        return value.isoformat(timespec="seconds") + "Z"
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (set, tuple)):
        return list(value)
    return str(value)


class Route:
    def __init__(self, method, pattern, handler, auth, page, action, limit):
        self.method = method
        self.regex = re.compile("^" + re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", pattern) + "$")
        self.handler = handler
        self.auth = auth
        self.page = page
        self.action = action
        self.limit = limit  # (requests, seconds) per user, for expensive or abusable routes


class App:
    def __init__(self, config):
        self.config = config
        self.routes = []
        self.authenticate = None  # set by the auth module: (request) -> None, raises HttpError
        self.authorize = None  # (request, route) -> None, raises HttpError
        self.session_cookie = "nt_session"
        self.after_request = []  # callables run after every request (e.g. close the DB connection)

    def route(self, method, pattern, auth="user", page=None, action=None, limit=None):
        def decorator(fn):
            self.routes.append(Route(method, pattern, fn, auth, page, action, limit))
            return fn
        return decorator

    def dispatch(self, request):
        try:
            if request.method in STATE_CHANGING:
                self._check_csrf(request)
            allowed = []
            for route in self.routes:
                match = route.regex.match(request.path)
                if not match:
                    continue
                if route.method != request.method:
                    allowed.append(route.method)
                    continue
                request.params = match.groupdict()
                if self.authenticate:
                    self.authenticate(request, route.auth)
                if self.authorize and route.auth == "user":
                    self.authorize(request, route)
                result = route.handler(request)
                return result if isinstance(result, Response) else Response(result)
            if allowed:
                raise HttpError(405, "Method not allowed.", "method_not_allowed")
            raise HttpError(404, "Not found.")
        except HttpError as error:
            response = Response({"error": error.code, "message": error.message, **error.extra}, status=error.status)
            if error.code == "unauthenticated":  # the session is gone; wrong codes or passwords keep the sign-in going
                response.clear_cookie(self.session_cookie, secure=self.config.cookie_secure)
            return response
        except Exception:
            log.error("Unhandled error on %s %s\n%s", request.method, request.path, traceback.format_exc())
            return Response({"error": "server_error", "message": "Something went wrong on the server. The error was logged."}, status=500)
        finally:
            for hook in self.after_request:
                try:
                    hook()
                except Exception:  # noqa: BLE001 - cleanup must never replace the response
                    log.exception("after_request hook failed")

    @staticmethod
    def _check_csrf(request):
        # Browsers can't send this custom header cross-site without a CORS pre-flight, which we never allow.
        if request.headers.get("X-NileTech-Request") != "1":
            raise HttpError(403, "Missing request header.", "csrf")
        origin = request.headers.get("Origin")
        host = request.headers.get("X-Forwarded-Host") or request.headers.get("Host")
        if origin and host and urlsplit(origin).netloc != host:
            raise HttpError(403, "Cross-site request blocked.", "csrf")


def make_handler(app):
    config = app.config
    static_root = os.path.abspath(config.static_dir) if config.static_dir else None

    class Handler(BaseHTTPRequestHandler):
        server_version = "niletech"
        sys_version = ""
        protocol_version = "HTTP/1.1"
        timeout = 30  # seconds a client may take to send its request

        def log_message(self, fmt, *args):
            log.info("%s %s", self._client_ip(), fmt % args)

        def _client_ip(self):
            peer = self.client_address[0]
            if peer in ("127.0.0.1", "::1"):
                # nginx sets X-Real-IP to the address it trusts (see deploy/nginx.conf)
                return (self.headers.get("X-Real-IP") or peer)[:45]
            return peer

        def _handle(self):
            parts = urlsplit(self.path)
            if not parts.path.startswith("/api/"):
                if static_root and self.command == "GET":
                    return self._static(parts.path)
                return self._send(Response({"error": "not_found", "message": "Not found."}, status=404))
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:
                self.close_connection = True  # the unread body would be parsed as the next request
            if length < 0:
                return self._send(Response({"error": "bad_request", "message": "Invalid Content-Length."}, status=400))
            if length > MAX_BODY:
                return self._send(Response({"error": "too_large", "message": "Request too large."}, status=413))
            body = self.rfile.read(length) if length else b""
            request = Request(self.command, parts.path, parse_qs(parts.query), self.headers, body, self._client_ip())
            self._send(app.dispatch(request))

        def _static(self, path):
            rel = path.lstrip("/") or "index.html"
            full = os.path.abspath(os.path.join(static_root, rel))
            if not full.startswith(static_root + os.sep) or not os.path.isfile(full):
                full = os.path.join(static_root, "index.html")
            with open(full, "rb") as handle:
                data = handle.read()
            ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
            if full.endswith(".js"):
                ctype = "text/javascript"
            self._send(Response(data, content_type=ctype))

        def _send(self, response):
            payload = response.encode()
            self.send_response(response.status)
            ctype = response.content_type
            if ctype.startswith(("application/json", "text/")) and "charset" not in ctype:
                ctype += "; charset=utf-8"
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for name, value in response.headers.items():
                self.send_header(name, value)
            for cookie in response.cookies:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

    return Handler


def serve(app):
    server = ThreadingHTTPServer((app.config.listen_host, app.config.listen_port), make_handler(app))
    server.daemon_threads = True
    log.info("listening on %s:%s", app.config.listen_host, app.config.listen_port)
    return server
