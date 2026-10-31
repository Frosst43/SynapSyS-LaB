"""Synthetic security assertions; no execution result is embedded here."""

from contextlib import closing, redirect_stdout
from dataclasses import replace
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPResponse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock
from urllib.parse import urlencode

from synapsys_lab import __main__ as cli
from synapsys_lab.config import DEFAULT_CONFIG
from synapsys_lab.host import MAX_RESPONSE_BYTES, ROUTES, make_server
from synapsys_lab.local_auth import (AuthenticationError, COOKIE_NAME, LocalSecurity,
                                     SESSION_TTL, read_access_code)
from synapsys_lab.state import PrivateStateBoundaryError, PrivateStateStore


class LocalSecurityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "private"
        self.store = PrivateStateStore(self.root / "private-state.sqlite3")
        self.server = make_server(self.store)
        self.port = self.server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)

    def request(self, method, path, payload=None, headers=None, raw=None):
        values = {"Host": f"127.0.0.1:{self.port}"}
        values.update(headers or {})
        body = raw if raw is not None else (json.dumps(payload) if payload is not None else None)
        if body is not None:
            values.setdefault("Content-Type", "application/json")
        connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            connection.request(method, path, body=body, headers=values)
            response = connection.getresponse()
            return response.status, response.getheaders(), response.read()
        finally:
            connection.close()

    def challenge(self):
        status, headers, body = self.request("GET", "/access")
        self.assertEqual(status, 200)
        cookie = next(value.split(";", 1)[0] for key, value in headers if key.lower() == "set-cookie")
        csrf = re.search(rb'name="csrf_token" value="([0-9a-f]{64})"', body).group(1).decode()
        return {"Cookie": cookie, "Origin": self.origin, "X-CSRF-Token": csrf}

    def login(self):
        status, headers, body = self.request("POST", "/api/v1/session/login",
                                            {"access_code": read_access_code(self.root)}, self.challenge())
        self.assertEqual(status, 200)
        cookie = next(value.split(";", 1)[0] for key, value in headers
                      if key.lower() == "set-cookie" and value.startswith(COOKIE_NAME + "="))
        for key, value in headers:
            if key.lower() == "set-cookie":
                self.assertIn("HttpOnly", value)
                self.assertIn("SameSite=Strict", value)
                self.assertIn("Path=/", value)
        return {"Cookie": cookie, "Origin": self.origin,
                "X-CSRF-Token": json.loads(body)["csrf_token"]}

    def test_a44_public_health_and_private_routes(self):
        before = self.store.snapshot()
        status, _, body = self.request("GET", "/healthz")
        self.assertEqual((status, json.loads(body)), (200, {"status": "ok"}))
        secret = read_access_code(self.root).encode()
        for path in ("/api/v1/status", "/api/v1/session", "/app.js", "/styles.css",
                     "/api/v1/security/audit", "/api/v1/capabilities"):
            status, _, body = self.request("GET", path)
            self.assertEqual(status, 401, path)
            self.assertNotIn(secret, body)
            self.assertNotIn(str(self.root).encode(), body)
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 303)
        self.assertIn(("Location", "/access"), headers)
        self.assertNotIn(secret, body)
        status, _, page = self.request("GET", "/access")
        self.assertEqual(status, 200)
        self.assertIn(b"synapsys-lab access-code", page)
        self.assertNotIn(secret, page)
        self.assertNotIn(b"<script", page)
        self.assertEqual(self.store.snapshot(), before)
        headers = self.login()
        self.assertEqual(self.request("GET", "/api/v1/status", headers=headers)[0], 200)

    def test_a45_every_private_post_requires_origin_host_and_csrf_before_change(self):
        auth = self.login()
        paths = {
            "/api/v1/updates/preflight": {"migration_id": "foundation-v1-to-v2"},
            "/api/v1/updates/confirm": {"migration_id": "foundation-v1-to-v2", "plan_identity": "0" * 64},
            "/api/v1/session/logout": {},
        }
        declared = {path for method, path, authority in ROUTES
                    if method == "POST" and authority == "session_csrf"}
        self.assertEqual(declared, set(paths))
        for path, payload in paths.items():
            for field, replacement in (("Origin", None), ("Origin", "http://example.invalid"),
                                       ("X-CSRF-Token", None), ("X-CSRF-Token", "0" * 64),
                                       ("Host", "localhost:" + str(self.port)),
                                       ("Host", "127.0.0.1:1"), ("Host", "127.0.0.2:" + str(self.port))):
                with self.subTest(path=path, field=field, replacement=replacement):
                    before = self.store.snapshot()
                    bad = dict(auth)
                    if replacement is None:
                        bad.pop(field, None)
                    else:
                        bad[field] = replacement
                    self.assertEqual(self.request("POST", path, payload, bad)[0], 403)
                    self.assertEqual(self.store.snapshot(), before)
        status, _, body = self.request("POST", "/api/v1/updates/preflight",
                                      paths["/api/v1/updates/preflight"], auth)
        self.assertEqual(status, 200)
        plan = json.loads(body)["plan_identity"]
        status, _, body = self.request("POST", "/api/v1/updates/confirm",
                                      {"migration_id": "foundation-v1-to-v2", "plan_identity": plan}, auth)
        self.assertEqual((status, json.loads(body)["outcome"]), (200, "applied"))
        self.assertTrue(list((self.root / "backups").iterdir()))
        self.assertEqual(self.request("POST", "/api/v1/session/logout", {}, auth)[0], 200)
        self.assertEqual(self.request("GET", "/api/v1/status", headers=auth)[0], 401)

    def test_a38_missing_and_expired_sessions_preserve_foundation(self):
        auth = self.login()
        token = auth["Cookie"].split("=", 1)[1]
        session = self.server.security.authenticate(token)
        expired_at = self.server.security._now() + SESSION_TTL + 1
        self.assertGreater(expired_at, session.expires_at)
        expired_timestamp = datetime.fromtimestamp(expired_at, timezone.utc).isoformat()
        before = self.store.snapshot()
        for headers in ({"Origin": self.origin}, auth):
            if headers is auth:
                self.server.security._clock = lambda: expired_at
                with self.assertRaises(AuthenticationError) as caught:
                    self.server.security.authenticate(token)
                self.assertEqual(caught.exception.code, "authentication_required")
                self.assertEqual(caught.exception.status, 401)
            audit_before = self.server.security.audit_page()
            status, _, body = self.request("POST", "/api/v1/updates/confirm",
                                           {"migration_id": "foundation-v1-to-v2", "plan_identity": "0" * 64}, headers)
            self.assertEqual(status, 401)
            self.assertEqual(self.store.snapshot(), before)
            self.assertEqual(json.loads(body), {"api_version": "1", "error": "authentication_required"})
            audit_after = self.server.security.audit_page()
            self.assertEqual(audit_after[:-1], audit_before)
            self.assertEqual(len(audit_after), len(audit_before) + 1)
            self.assertEqual(audit_after[-1]["event_type"], "authorization_rejected")
            self.assertEqual(audit_after[-1]["reason_code"], "authentication_required")
            self.assertEqual(audit_after[-1]["previous_hash"], audit_before[-1]["event_hash"])
            if headers is auth:
                self.assertEqual(audit_after[-1]["occurred_at"], expired_timestamp)

    def test_original_slash_targets_are_rejected_before_dispatch_over_loopback(self):
        auth = self.login()
        before = self.store.snapshot()
        for headers in ({}, auth):
            for target in ("//healthz", "///api/v1/status"):
                with self.subTest(target=target, authenticated=bool(headers)):
                    audit_before = self.server.security.audit_page()
                    lines = [f"GET {target} HTTP/1.1", f"Host: 127.0.0.1:{self.port}",
                             "Connection: close"]
                    lines.extend(f"{key}: {value}" for key, value in headers.items())
                    wire = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
                    with mock.patch.object(self.server.RequestHandlerClass, "_dispatch",
                                           side_effect=AssertionError("malformed target reached dispatch")) as dispatch:
                        with socket.create_connection(("127.0.0.1", self.port), timeout=3) as connection:
                            connection.sendall(wire)
                            with closing(HTTPResponse(connection)) as response:
                                response.begin()
                                body = response.read(MAX_RESPONSE_BYTES + 1)
                                self.assertEqual(response.status, 400)
                                self.assertEqual(response.getheader("Connection"), "close")
                                self.assertLessEqual(len(body), MAX_RESPONSE_BYTES)
                                self.assertEqual(json.loads(body), {
                                    "api_version": "1",
                                    "error": "absolute_or_decorated_request_target_rejected"})
                        dispatch.assert_not_called()
                    self.assertEqual(self.store.snapshot(), before)
                    audit_after = self.server.security.audit_page()
                    self.assertEqual(audit_after[:-1], audit_before)
                    self.assertEqual(len(audit_after), len(audit_before) + 1)
                    self.assertEqual(audit_after[-1]["event_type"], "authorization_rejected")
                    self.assertEqual(audit_after[-1]["reason_code"], "request_rejected")
        status, _, body = self.request("GET", "/healthz")
        self.assertEqual((status, json.loads(body)), (200, {"status": "ok"}))
        self.assertEqual(self.request("GET", "/api/v1/status")[0], 401)
        self.assertEqual(self.request("GET", "/api/v1/status", headers=auth)[0], 200)
        self.assertEqual(self.request("GET", "/healthz", headers={"Host": "example.invalid"})[0], 403)
        payload = {"migration_id": "foundation-v1-to-v2"}
        for field in ("Origin", "X-CSRF-Token"):
            bad = dict(auth)
            bad.pop(field)
            self.assertEqual(self.request("POST", "/api/v1/updates/preflight", payload, bad)[0], 403)
        status, _, body = self.request("POST", "/api/v1/updates/preflight", payload, auth)
        self.assertEqual((status, json.loads(body)["outcome"]), (200, "ready"))
        self.assertEqual(self.store.snapshot(), before)

    def test_request_boundary_propagates_unrelated_exceptions(self):
        handler_class = self.server.RequestHandlerClass
        handler = handler_class.__new__(handler_class)
        handler.requestline = "GET /api/v1/status HTTP/1.1"
        handler.command = "GET"
        handler.path = "/api/v1/status"
        failure = RuntimeError("synthetic unrelated dispatch failure")
        before = self.store.snapshot()
        audit_before = self.server.security.audit_page()
        with mock.patch.object(handler, "_dispatch", side_effect=failure) as dispatch:
            with mock.patch.object(handler, "_json") as response:
                with self.assertRaises(RuntimeError) as caught:
                    handler._handle()
                self.assertIs(caught.exception, failure)
                dispatch.assert_called_once_with()
                response.assert_not_called()
        self.assertEqual(self.store.snapshot(), before)
        self.assertEqual(self.server.security.audit_page(), audit_before)

    def test_foreign_installation_credentials_and_session_are_rejected(self):
        other = LocalSecurity(self.root.parent / "other")
        self.assertNotEqual(read_access_code(other.private_root), read_access_code(self.root))
        status, _, _ = self.request("POST", "/api/v1/session/login",
                                    {"access_code": read_access_code(other.private_root)}, self.challenge())
        self.assertEqual(status, 401)
        challenge, csrf = other.challenge()
        session = other.login(read_access_code(other.private_root), challenge, csrf)
        status, _, _ = self.request("GET", "/api/v1/status", headers={
            "Cookie": COOKIE_NAME + "=" + session.token})
        self.assertEqual(status, 401)

    def test_login_form_is_csrf_protected_without_inline_script(self):
        challenge = self.challenge()
        body = urlencode({"access_code": read_access_code(self.root),
                          "csrf_token": challenge["X-CSRF-Token"]})
        headers = {"Cookie": challenge["Cookie"], "Origin": self.origin,
                   "Content-Type": "application/x-www-form-urlencoded"}
        status, response_headers, _ = self.request("POST", "/api/v1/session/login", headers=headers, raw=body)
        self.assertEqual(status, 303)
        self.assertIn(("Location", "/"), response_headers)
        headers.pop("Origin")
        self.assertEqual(self.request("POST", "/api/v1/session/login", headers=headers, raw=body)[0], 403)

    def test_strict_bodies_and_targets_do_not_mutate_state(self):
        auth = self.login()
        before = self.store.snapshot()
        for raw in ('{"migration_id":"x","migration_id":"y"}',
                    '{"migration_id":NaN}', '{"migration_id":Infinity}',
                    '{"migration_id":true}', '{"migration_id":',
                    '{"migration_id":"x","execute":true}', '[]'):
            self.assertEqual(self.request("POST", "/api/v1/updates/preflight", headers=auth, raw=raw)[0], 400)
        for path in ("/../installation-secret", "/%2e%2e/installation-secret",
                     "/api/v1/status?access_code=synthetic", "//example.invalid/a"):
            self.assertEqual(self.request("GET", path, headers=auth)[0], 400)
        self.assertEqual(self.store.snapshot(), before)

    def test_duplicate_host_and_origin_headers_fail_closed(self):
        auth = self.login()
        for duplicate in ("Host", "Origin", "X-CSRF-Token"):
            connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
            try:
                connection.putrequest("POST", "/api/v1/session/logout", skip_host=True)
                values = {"Host": f"127.0.0.1:{self.port}", **auth,
                          "Content-Type": "application/json", "Content-Length": "2"}
                for key, value in values.items():
                    connection.putheader(key, value)
                connection.putheader(duplicate, values[duplicate])
                connection.endheaders(b"{}")
                response = connection.getresponse()
                self.assertIn(response.status, {400, 403})
                response.read()
            finally:
                connection.close()
        self.assertEqual(self.request("GET", "/api/v1/status", headers=auth)[0], 200)

    def test_a39_a40_a41_a42_closed_routes_and_shell_values(self):
        auth = self.login()
        before = self.store.snapshot()
        for path in ("/api/v1/sources/write", "/api/v1/execute", "/api/v1/provider",
                     "/api/v1/security/audit"):
            for method in ("POST", "PUT", "PATCH", "DELETE"):
                self.assertIn(self.request(method, path, {"command": "$(touch /synthetic); exit"}, auth)[0], {404, 405})
        status, _, body = self.request("POST", "/api/v1/updates/preflight",
                                      {"migration_id": "$(touch /synthetic); exit"}, auth)
        self.assertEqual((status, json.loads(body)["outcome"]), (200, "rejected"))
        self.assertEqual(self.store.snapshot(), before)
        status, _, body = self.request("GET", "/api/v1/capabilities", headers=auth)
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(all(item["state"] == "DISABLED" for item in data["capabilities"]))
        self.assertEqual(data["real_training_qualification"], "NOT_EXECUTED")
        for flag in ("--execute", "--external-write", "--bind-host"):
            with redirect_stdout(io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
                with self.assertRaises(SystemExit):
                    cli.main([flag])

    def test_a30_bind_validation_precedes_private_state_and_forwarded_headers_are_ignored(self):
        untouched = self.root.parent / "untouched" / "private-state.sqlite3"
        with self.assertRaises(ValueError):
            make_server(PrivateStateStore(untouched), config=replace(DEFAULT_CONFIG, bind_host="0.0.0.0"))
        self.assertFalse(untouched.exists())
        self.assertEqual(self.server.socket.getsockname()[0], "127.0.0.1")
        auth = self.login()
        auth.update({"Host": "example.invalid", "X-Forwarded-Host": f"127.0.0.1:{self.port}",
                     "Forwarded": f"host=127.0.0.1:{self.port}"})
        self.assertEqual(self.request("GET", "/api/v1/status", headers=auth)[0], 403)

    def test_security_audit_is_minimal_chained_and_atomic(self):
        auth = self.login()
        self.request("POST", "/api/v1/session/logout", {}, auth)
        rows = self.server.security.audit_page()
        previous = "0" * 64
        for sequence, row in enumerate(rows, 1):
            self.assertEqual(row["sequence"], sequence)
            self.assertEqual(row["previous_hash"], previous)
            body = {key: value for key, value in row.items() if key != "event_hash"}
            actual = hashlib.sha256(json.dumps(body, ensure_ascii=False, allow_nan=False,
                                               sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            self.assertEqual(row["event_hash"], actual)
            previous = actual
        serialized = json.dumps(rows)
        self.assertNotIn(read_access_code(self.root), serialized)
        self.assertNotIn(auth["Cookie"].split("=", 1)[1], serialized)
        self.assertNotIn(str(self.root), serialized)
        with closing(self.server.security._connect()) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM security_audit")
            connection.rollback()
        challenge, csrf = self.server.security.challenge()
        with mock.patch.object(self.server.security, "_audit", side_effect=sqlite3.OperationalError("synthetic")):
            with self.assertRaises(sqlite3.OperationalError):
                self.server.security.login(read_access_code(self.root), challenge, csrf)
        with closing(self.server.security._connect()) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM security_sessions").fetchone()[0], 0)

    def test_credential_modes_links_expiry_and_restart(self):
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.root / "installation-secret").stat().st_mode & 0o777, 0o600)
        root = self.root.parent / "clock"
        now = [1000.0]
        security = LocalSecurity(root, clock=lambda: now[0])
        challenge, csrf = security.challenge()
        session = security.login(read_access_code(root), challenge, csrf)
        now[0] += SESSION_TTL - 1
        self.assertEqual(security.authenticate(session.token).token, session.token)
        now[0] += 1
        with self.assertRaises(AuthenticationError):
            security.authenticate(session.token)
        secret = read_access_code(root)
        security.start()
        security.close()
        replacement = LocalSecurity(root, clock=lambda: 1001)
        self.assertEqual(read_access_code(root), secret)
        with self.assertRaises(AuthenticationError):
            replacement.authenticate(session.token)
        linked = self.root.parent / "linked"
        linked.mkdir(mode=0o700)
        os.link(root / "installation-secret", linked / "installation-secret")
        with self.assertRaises(PrivateStateBoundaryError):
            read_access_code(linked)

    def test_access_code_command_and_normal_serve_output_are_separate(self):
        output = io.StringIO()
        with mock.patch.object(cli, "DEFAULT_CONFIG") as config:
            config.state_path.return_value = self.store.database_path
            with redirect_stdout(output):
                cli.main(["access-code"])
        self.assertEqual(output.getvalue().strip(), read_access_code(self.root))
        output = io.StringIO()
        with mock.patch.object(cli, "run") as run, mock.patch.object(cli, "read_access_code") as read:
            with redirect_stdout(output):
                cli.main(["serve"])
            run.assert_called_once_with()
            read.assert_not_called()
        self.assertEqual(output.getvalue(), "")

    def test_runtime_auth_and_foundation_flow_make_no_outbound_connect(self):
        # The HTTP client owns the allowed connects; the serving thread must never connect.
        real_connect = socket.socket.connect
        attempts = []
        def guard(connection, address):
            attempts.append((threading.get_ident(), address))
            if threading.get_ident() == self.thread.ident:
                raise AssertionError("server attempted outbound connection")
            if not isinstance(address, tuple) or address[0] != "127.0.0.1":
                raise AssertionError("non-loopback client destination")
            return real_connect(connection, address)
        with mock.patch.object(socket.socket, "connect", new=guard):
            auth = self.login()
            self.assertEqual(self.request("GET", "/api/v1/status", headers=auth)[0], 200)
            self.assertEqual(self.request("POST", "/api/v1/updates/preflight",
                                         {"migration_id": "foundation-v1-to-v2"}, auth)[0], 200)
        self.assertTrue(attempts)
        self.assertFalse(any(identity == self.thread.ident for identity, _ in attempts))


if __name__ == "__main__":
    unittest.main()
