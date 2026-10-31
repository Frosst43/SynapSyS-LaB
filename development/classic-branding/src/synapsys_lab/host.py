"""Authenticated, fixed IPv4 loopback HTTP boundary using the standard library."""

from contextlib import closing
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib.metadata import PackageNotFoundError, version
import json
from pathlib import Path
import sqlite3
from urllib.parse import parse_qs, urlsplit, urlunsplit

from . import __version__
from .bundle import load_installed_bundle
from .config import DEFAULT_CONFIG
from .local_auth import (AuthenticationError, CHALLENGE_COOKIE, CHALLENGE_TTL,
                         COOKIE_NAME, LocalSecurity, SESSION_TTL)
from .private_recovery import create_backup
from .state import PrivateStateBoundaryError, PrivateStateStore


MAX_REQUEST_BYTES = 4096
MAX_RESPONSE_BYTES = 1048576
ASSET_CSP = ("default-src 'self'; connect-src 'self'; img-src 'self'; "
             "style-src 'self'; script-src 'self'; object-src 'none'; "
             "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
             "worker-src 'none'; media-src 'none'; font-src 'none'")
DATA_CSP = "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
ROUTES = (
    ("GET", "/healthz", "availability"),
    ("GET", "/access", "access_bootstrap"),
    ("POST", "/api/v1/session/login", "access_bootstrap"),
    ("GET", "/api/v1/session", "session"),
    ("POST", "/api/v1/session/logout", "session_csrf"),
    ("GET", "/api/v1/status", "session"),
    ("GET", "/api/v1/capabilities", "session"),
    ("GET", "/api/v1/security/audit", "session"),
    ("POST", "/api/v1/updates/preflight", "session_csrf"),
    ("POST", "/api/v1/updates/confirm", "session_csrf"),
    ("GET", "/", "session"),
    ("GET", "/index.html", "session"),
    ("GET", "/styles.css", "session"),
    ("GET", "/app.js", "session"),
)
FUTURE_CAPABILITIES = (
    "controlled_execution", "external_write", "training_control",
    "advanced_comparison", "dataset_diagnostics", "mobile_access",
)
_STATE_ERRORS = (OSError, PrivateStateBoundaryError, sqlite3.Error, KeyError, TypeError, ValueError)


class RequestError(Exception):
    def __init__(self, code, status=400):
        self.code, self.status = code, status


def installed_version():
    try:
        return version("synapsys-lab")
    except PackageNotFoundError:
        return __version__


def _strict_object(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    def constant(value):
        raise ValueError("non-finite number")

    value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    if not isinstance(value, dict):
        raise ValueError("object required")
    return value


def _foundation_status(store, config):
    # Preserve the Foundation response contract without reading private records
    # or the complete historical audit into memory for a status request.
    with closing(store._connect(query_only=True)) as connection:
        try:
            connection.execute("BEGIN")
            metadata = dict(connection.execute("SELECT key,value FROM app_metadata"))
            count = connection.execute("SELECT COUNT(*) FROM migration_history").fetchone()[0]
            latest = connection.execute("SELECT * FROM migration_history ORDER BY applied_at DESC, "
                                        "migration_id DESC LIMIT 1").fetchone()
            rows = connection.execute("SELECT * FROM audit_events ORDER BY event_id DESC LIMIT 50").fetchall()
            events = []
            for row in reversed(rows):
                event = dict(row)
                try:
                    event["details"] = json.loads(event.pop("details_json"))
                except (TypeError, ValueError):
                    event["details"] = {"diagnostic": "invalid_local_audit_payload"}
                events.append(event)
            return {"api_version": config.status_api_version,
                    "identity": {"name": metadata["product_name"]},
                    "installed_version": installed_version(),
                    "health": {"status": "ok", "database": "ok"},
                    "migration_status": {"schema_version": int(metadata["private_schema_version"]),
                                         "applied_count": count, "latest": dict(latest) if latest else None},
                    "audit_events": events}
        finally:
            connection.rollback()


class LoopbackHTTPServer(HTTPServer):
    """One bounded request at a time; no unbounded per-client thread creation."""
    allow_reuse_address = True
    request_queue_size = 8
    security = None

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(5)
        return connection, address

    def handle_error(self, request, client_address):
        # Request bodies, headers and paths must never enter an exception log.
        return

    def server_close(self):
        try:
            super().server_close()
        finally:
            if self.security is not None:
                self.security.close()


def _handler_for(store, config, bundle, security):
    class Handler(BaseHTTPRequestHandler):
        server_version = "SynapSySLab"
        sys_version = ""

        def log_message(self, format, *args):
            return

        def send_error(self, code, message=None, explain=None):
            self._json(code, {"api_version": "1", "error": "request_rejected"})

        def _send(self, status, content, media_type, *, csp=DATA_CSP, headers=()):
            if len(content) > MAX_RESPONSE_BYTES:
                status = 413
                content = b'{"api_version":"1","error":"response_limit_exceeded"}'
                media_type = "application/json; charset=utf-8"
                headers = ()
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", media_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Connection", "close")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", csp)
            for key, value in headers:
                self.send_header(key, value)
            self.end_headers()
            if getattr(self, "command", None) != "HEAD":
                self.wfile.write(content)

        def _json(self, status, payload, *, headers=()):
            raw = json.dumps(payload, ensure_ascii=False, allow_nan=False,
                             sort_keys=True, separators=(",", ":")).encode("utf-8")
            self._send(status, raw, "application/json; charset=utf-8", headers=headers)

        def _single(self, name, *, required=False):
            values = self.headers.get_all(name, [])
            if len(values) > 1 or (required and len(values) != 1):
                raise RequestError("request_header_invalid")
            return values[0] if values else None

        def _authority(self):
            return "127.0.0.1:" + str(self.server.server_address[1])

        def _origin(self):
            return urlunsplit(("http", self._authority(), "", "", ""))

        def _target(self):
            try:
                host = self._single("Host", required=True)
            except RequestError:
                raise AuthenticationError("host_rejected", 403) from None
            if host != self._authority():
                # Keep the prior Foundation error identity for clients.
                raise AuthenticationError("non_loopback_host_rejected", 403)
            if (len(self.path) > 2048 or not self.path.startswith("/")
                    or self.path.startswith("//") or any(c in self.path for c in "%\\\r\n\x00")):
                raise RequestError("absolute_or_decorated_request_target_rejected")
            target = urlsplit(self.path)
            if target.scheme or target.netloc or target.query or target.fragment:
                raise RequestError("absolute_or_decorated_request_target_rejected")
            if any(part in {".", ".."} for part in target.path.split("/")):
                raise RequestError("absolute_or_decorated_request_target_rejected")
            return target.path

        def _check_origin(self):
            if self._single("Origin") != self._origin():
                raise AuthenticationError("origin_rejected", 403)
            # Forwarded headers are deliberately never consulted.

        def _cookie(self, name):
            raw = self._single("Cookie")
            if raw is None:
                return None
            if len(raw) > 2048:
                raise RequestError("request_header_invalid")
            cookies = {}
            for part in raw.split(";"):
                key, separator, value = part.strip().partition("=")
                if not separator or key in cookies:
                    raise RequestError("request_header_invalid")
                cookies[key] = value
            return cookies.get(name)

        def _body(self):
            if self._single("Transfer-Encoding") is not None or self._single("Content-Encoding") is not None:
                raise RequestError("request_encoding_rejected")
            value = self._single("Content-Length", required=True)
            if not value.isascii() or not value.isdigit():
                raise RequestError("valid_content_length_required")
            length = int(value)
            if not 2 <= length <= MAX_REQUEST_BYTES:
                raise RequestError("request_body_size_invalid")
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise RequestError("request_body_incomplete")
            return raw

        def _payload(self, keys, *, login=False):
            media_type = (self._single("Content-Type") or "").split(";", 1)[0].strip().lower()
            if media_type not in ({"application/json", "application/x-www-form-urlencoded"}
                                  if login else {"application/json"}):
                raise RequestError("application_json_required", 415)
            try:
                raw = self._body()
                if media_type == "application/json":
                    value = _strict_object(raw)
                else:
                    fields = parse_qs(raw.decode("utf-8"), keep_blank_values=True,
                                      strict_parsing=True, max_num_fields=2)
                    if any(len(items) != 1 for items in fields.values()):
                        raise ValueError("duplicate field")
                    value = {key: items[0] for key, items in fields.items()}
                expected = keys | {"csrf_token"} if media_type != "application/json" else keys
                if set(value) != expected or any(not isinstance(item, str) for item in value.values()):
                    raise RequestError("request_shape_invalid")
                if any(len(item) > 256 for item in value.values()):
                    raise RequestError("request_shape_invalid")
                return value, media_type
            except (UnicodeError, ValueError, RecursionError):
                raise RequestError("invalid_json") from None

        def _access(self):
            challenge, csrf = security.challenge()
            content = ("<!doctype html><html lang=\"es\"><meta charset=\"utf-8\">"
                       "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
                       "<title>Acceso — SynapSyS-Lab</title><main><h1>Acceso local</h1>"
                       "<p>Obtén el código en una terminal local con "
                       "<code>synapsys-lab access-code</code>. El arranque no muestra el código.</p>"
                       "<form method=\"post\" action=\"/api/v1/session/login\">"
                       "<label for=\"access-code\">Código de esta instalación</label>"
                       "<input id=\"access-code\" name=\"access_code\" type=\"password\" "
                       "autocomplete=\"off\" required maxlength=\"64\">"
                       "<input type=\"hidden\" name=\"csrf_token\" value=\"" + escape(csrf, quote=True) + "\">"
                       "<button type=\"submit\">Iniciar sesión</button></form></main></html>")
            self._send(200, content.encode("utf-8"), "text/html; charset=utf-8", headers=(
                ("Set-Cookie", f"{CHALLENGE_COOKIE}={challenge}; HttpOnly; SameSite=Strict; Path=/; Max-Age={CHALLENGE_TTL}"),))

        def _login(self):
            payload, media_type = self._payload({"access_code"}, login=True)
            csrf = payload.get("csrf_token") if media_type != "application/json" else self._single("X-CSRF-Token")
            session = security.login(payload["access_code"], self._cookie(CHALLENGE_COOKIE), csrf)
            headers = (("Set-Cookie", f"{COOKIE_NAME}={session.token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL}"),
                       ("Set-Cookie", f"{CHALLENGE_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"))
            if media_type == "application/json":
                self._json(200, {"api_version": "1", "csrf_token": session.csrf_token,
                                 "expires_at": session.expires_at}, headers=headers)
            else:
                self._send(303, b"", "text/plain; charset=utf-8", headers=(*headers, ("Location", "/")))

        def _dispatch(self):
            path = self._target()
            if self.command == "GET" and path == "/healthz":
                self._json(200, {"status": "ok"})
                return
            if self.command == "GET" and path == "/access":
                self._access()
                return
            mutation = self.command != "GET"
            if mutation:
                self._check_origin()
            if self.command == "POST" and path == "/api/v1/session/login":
                self._login()
                return
            session = security.authenticate(self._cookie(COOKIE_NAME),
                                            self._single("X-CSRF-Token"), mutation=mutation)
            if self.command == "GET":
                if path == "/api/v1/session":
                    self._json(200, {"api_version": "1", "csrf_token": session.csrf_token,
                                     "expires_at": session.expires_at})
                elif path == "/api/v1/status":
                    self._json(200, _foundation_status(store, config))
                elif path == "/api/v1/capabilities":
                    self._json(200, {"api_version": "1", "capabilities": [
                        {"capability_id": name, "state": "DISABLED"} for name in FUTURE_CAPABILITIES],
                        "real_training_qualification": "NOT_EXECUTED"})
                elif path == "/api/v1/security/audit":
                    events = security.audit_page()
                    self._json(200, {"api_version": "1", "events": events,
                                     "next_after": events[-1]["sequence"] if events else 0})
                elif path in {"/", "/index.html", "/styles.css", "/app.js"}:
                    asset = bundle.asset_for_request(path) if bundle else None
                    if asset is None:
                        self._json(503, {"api_version": "1", "error": "packaged_web_bundle_not_available",
                                         "identity": {"name": "SynapSyS-Lab"}})
                    else:
                        self._send(200, asset.content, asset.media_type, csp=ASSET_CSP)
                else:
                    self._json(404, {"api_version": "1", "error": "not_found"})
                return
            if self.command != "POST":
                security.reject("method_rejected")
                self._json(405, {"api_version": "1", "error": "method_not_allowed"})
                return
            if path == "/api/v1/session/logout":
                self._payload(set())
                security.logout(session)
                self._json(200, {"api_version": "1", "outcome": "revoked"}, headers=(
                    ("Set-Cookie", f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),))
            elif path == "/api/v1/updates/preflight":
                payload, _ = self._payload({"migration_id"})
                self._json(200, store.preflight_update(payload["migration_id"]))
            elif path == "/api/v1/updates/confirm":
                payload, _ = self._payload({"migration_id", "plan_identity"})
                reviewed = store.preflight_update(payload["migration_id"])
                if (reviewed.get("outcome") == "ready"
                        and reviewed.get("plan_identity") == payload["plan_identity"]):
                    create_backup(store)
                # Foundation itself atomically commits the migration and its audit.
                self._json(200, store.confirm_update(payload["migration_id"], payload["plan_identity"]))
            else:
                security.reject("capability_forbidden")
                self._json(404, {"api_version": "1", "error": "not_found"})

        def _handle(self):
            try:
                # BaseHTTPRequestHandler collapses leading slashes in self.path.
                # Its parsed request line retains the original target; inspect
                # that target before any route dispatch, including public routes.
                original_target = self.requestline.split()[1]
                if original_target.startswith("//"):
                    raise RequestError("absolute_or_decorated_request_target_rejected")
                self._dispatch()
            except (AuthenticationError, RequestError) as error:
                try:
                    security.reject("host_rejected" if error.code == "non_loopback_host_rejected" else error.code)
                except _STATE_ERRORS:
                    self._json(503, {"api_version": "1", "error": "local_state_unavailable"})
                    return
                if (error.code == "authentication_required" and self.command == "GET"
                        and self.path in {"/", "/index.html"}):
                    self._send(303, b"", "text/plain; charset=utf-8", headers=(("Location", "/access"),))
                else:
                    self._json(error.status, {"api_version": "1", "error": error.code})
            except _STATE_ERRORS:
                self._json(500, {"api_version": "1", "error": "local_state_unavailable"})

        do_GET = _handle
        do_POST = _handle
        do_PUT = _handle
        do_PATCH = _handle
        do_DELETE = _handle
        do_OPTIONS = _handle
        do_HEAD = _handle
        do_TRACE = _handle
        do_CONNECT = _handle

    return Handler


def make_server(store, port=0, config=DEFAULT_CONFIG, bundle=None):
    if config.bind_host != "127.0.0.1":
        raise ValueError("non-loopback binding is prohibited")
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("invalid listener port")
    store.initialize()
    security = LocalSecurity(store.database_path.parent)
    security.start()
    try:
        server = LoopbackHTTPServer(("127.0.0.1", port), _handler_for(store, config, bundle, security))
        server.security = security
        return server
    except BaseException:
        security.close()
        raise


def run(config=DEFAULT_CONFIG, state_path=None):
    path = config.state_path() if state_path is None else Path(state_path)
    bundle = load_installed_bundle()
    server = make_server(PrivateStateStore(path), port=config.port, config=config, bundle=bundle)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
