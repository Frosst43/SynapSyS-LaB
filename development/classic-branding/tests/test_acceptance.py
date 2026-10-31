from __future__ import annotations

import ast
from .security_client import HTTPConnection, make_server
import ipaddress
import json
from pathlib import Path
import shutil
import socket
import sqlite3
import tempfile
import threading
import tomllib
import unittest
from unittest import mock

from synapsys_lab.bundle import VerifiedWebBundle
from synapsys_lab.state import PrivateStateStore


ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT / "src" / "synapsys_lab"
WEB_ROOT = ROOT / "web"
VALID_MIGRATION = "foundation-v1-to-v2"
INVALID_MIGRATION = "invalid-schema-jump-v1-to-v3"
BUNDLE_FILES = {"app.js", "bundle-manifest.json", "index.html", "styles.css"}


class PythonAcceptanceTests(unittest.TestCase):
    @staticmethod
    def _seed_store(database_path: Path) -> PrivateStateStore:
        store = PrivateStateStore(database_path)
        store.initialize()
        with sqlite3.connect(database_path) as connection:
            connection.execute(
                "INSERT INTO private_state(record_key, schema_version, value_json, updated_at) "
                "VALUES (?, ?, ?, ?)",
                ("acceptance-seed", 1, '{"private":{"value":17}}', "2026-01-01T00:00:00Z"),
            )
        return store

    @staticmethod
    def _request(
        port: int,
        method: str,
        path: str,
        payload: dict[str, object] | None = None,
        host: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {"Host": host or f"127.0.0.1:{port}"}
        if body is not None:
            headers.update(
                {
                    "Content-Type": "application/json",
                    "Content-Length": str(len(body)),
                }
            )
        connection = HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            response_headers = {key.lower(): value for key, value in response.getheaders()}
            return response.status, response_headers, response.read()
        finally:
            connection.close()

    @staticmethod
    def _copy_bundle(target: Path) -> Path:
        target.mkdir(parents=True)
        for name in BUNDLE_FILES:
            shutil.copy2(WEB_ROOT / name, target / name)
        return target

    def test_valid_update_preserves_complete_private_state_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = self._seed_store(Path(directory) / "private-state.sqlite3")
            before = store.snapshot()

            preflight = store.preflight_update(VALID_MIGRATION)
            self.assertEqual(preflight["outcome"], "ready")
            self.assertTrue(preflight["allowed"])
            self.assertTrue(preflight["confirmation_required"])
            self.assertEqual(preflight["preserved_record_count"], 1)
            self.assertEqual(store.snapshot(), before)

            applied = store.confirm_update(VALID_MIGRATION, preflight["plan_identity"])
            self.assertEqual(applied["outcome"], "applied")
            self.assertTrue(applied["changed"])
            self.assertTrue(applied["audit_event_recorded"])

            after = store.snapshot()
            self.assertEqual(after["private_state"], before["private_state"])
            self.assertEqual(len(after["migration_history"]), 1)
            self.assertEqual(len(after["audit_events"]), 1)
            history = after["migration_history"][0]
            audit = after["audit_events"][0]
            self.assertEqual(history["migration_id"], VALID_MIGRATION)
            self.assertEqual(history["plan_identity"], preflight["plan_identity"])
            self.assertEqual(history["outcome"], "applied")
            self.assertEqual(audit["event_type"], "migration_applied")
            self.assertEqual(audit["migration_id"], VALID_MIGRATION)
            self.assertEqual(audit["occurred_at"], history["applied_at"])
            details = json.loads(audit["details_json"])
            self.assertEqual(details["plan_identity"], preflight["plan_identity"])
            self.assertEqual(details["preserved_record_count"], 1)

            metadata = {row["key"]: row["value"] for row in after["metadata"]}
            self.assertEqual(metadata["private_schema_version"], "2")
            replay = store.confirm_update(VALID_MIGRATION, preflight["plan_identity"])
            self.assertEqual(replay["outcome"], "already_applied")
            self.assertFalse(replay["changed"])
            self.assertFalse(replay["audit_event_recorded"])
            self.assertEqual(store.snapshot(), after)

    def test_invalid_wrong_identity_and_stale_updates_leave_snapshots_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private-state.sqlite3"
            store = self._seed_store(path)
            initial = store.snapshot()

            invalid = store.preflight_update(INVALID_MIGRATION)
            self.assertEqual(invalid["outcome"], "rejected")
            self.assertIn(
                "schema_transition_not_sequential",
                {item["code"] for item in invalid["diagnostics"]},
            )
            self.assertEqual(store.snapshot(), initial)

            wrong_identity = store.confirm_update(VALID_MIGRATION, "unreviewed")
            self.assertEqual(wrong_identity["outcome"], "rejected")
            self.assertEqual(wrong_identity["diagnostics"][0]["code"], "plan_identity_mismatch")
            self.assertEqual(store.snapshot(), initial)

            reviewed = store.preflight_update(VALID_MIGRATION)
            with sqlite3.connect(path) as connection:
                connection.execute(
                    "UPDATE app_metadata SET value = '2' WHERE key = 'private_schema_version'"
                )
            before_stale_confirmation = store.snapshot()
            stale = store.confirm_update(VALID_MIGRATION, reviewed["plan_identity"])
            self.assertEqual(stale["outcome"], "stale_preflight")
            self.assertEqual(stale["diagnostics"][0]["code"], "source_version_changed")
            self.assertEqual(store.snapshot(), before_stale_confirmation)

    def test_database_failure_rolls_back_state_history_and_audit_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private-state.sqlite3"
            store = self._seed_store(path)
            preflight = store.preflight_update(VALID_MIGRATION)
            with sqlite3.connect(path) as connection:
                connection.execute(
                    "CREATE TRIGGER reject_acceptance_audit BEFORE INSERT ON audit_events "
                    "BEGIN SELECT RAISE(ABORT, 'acceptance rollback fixture'); END"
                )
            before = store.snapshot()

            result = store.confirm_update(VALID_MIGRATION, preflight["plan_identity"])
            self.assertEqual(result["outcome"], "transaction_rolled_back")
            self.assertFalse(result["changed"])
            self.assertFalse(result["audit_event_recorded"])
            self.assertEqual(result["diagnostics"][0]["code"], "atomic_update_failed")
            self.assertEqual(store.snapshot(), before)

    def test_packaged_loopback_runtime_operates_with_outbound_connect_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = self._seed_store(Path(directory) / "private-state.sqlite3")
            bundle = VerifiedWebBundle.from_directory(WEB_ROOT)
            server = make_server(store, port=0, bundle=bundle)
            self.assertEqual(server.server_address[0], "127.0.0.1")
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            port = server.server_address[1]
            original_connect = socket.socket.connect
            observed_loopback_destinations: list[str] = []

            def guarded_connect(socket_object: socket.socket, address: object) -> object:
                if not isinstance(address, tuple) or not address:
                    raise AssertionError("non-IP connection destination rejected")
                host = str(address[0])
                try:
                    local = ipaddress.ip_address(host).is_loopback
                except ValueError:
                    local = host.lower() == "localhost"
                if not local:
                    raise AssertionError(f"outbound connection rejected: {host}")
                observed_loopback_destinations.append(host)
                return original_connect(socket_object, address)

            try:
                with mock.patch.object(socket.socket, "connect", new=guarded_connect):
                    status, headers, body = self._request(port, "GET", "/")
                    self.assertEqual(status, 200)
                    self.assertTrue(headers["content-type"].startswith("text/html"))
                    self.assertEqual(body, (WEB_ROOT / "index.html").read_bytes())

                    status, _, body = self._request(port, "GET", "/api/v1/status")
                    self.assertEqual(status, 200)
                    status_payload = json.loads(body)
                    self.assertEqual(status_payload["identity"], {"name": "SynapSyS-Lab"})
                    self.assertEqual(status_payload["health"], {"database": "ok", "status": "ok"})
                    self.assertEqual(status_payload["migration_status"]["schema_version"], 1)

                    status, _, body = self._request(
                        port,
                        "POST",
                        "/api/v1/updates/preflight",
                        {"migration_id": VALID_MIGRATION},
                    )
                    self.assertEqual(status, 200)
                    preflight = json.loads(body)
                    self.assertEqual(preflight["outcome"], "ready")

                    status, _, body = self._request(
                        port,
                        "POST",
                        "/api/v1/updates/confirm",
                        {
                            "migration_id": VALID_MIGRATION,
                            "plan_identity": preflight["plan_identity"],
                        },
                    )
                    self.assertEqual(status, 200)
                    self.assertEqual(json.loads(body)["outcome"], "applied")

                    status, _, body = self._request(
                        port,
                        "GET",
                        "/api/v1/status",
                        host="example.invalid",
                    )
                    self.assertEqual(status, 403)
                    self.assertEqual(json.loads(body)["error"], "non_loopback_host_rejected")

                    blocked = socket.socket()
                    try:
                        with self.assertRaisesRegex(AssertionError, "outbound connection rejected"):
                            blocked.connect(("203.0.113.1", 9))
                    finally:
                        blocked.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

            self.assertTrue(observed_loopback_destinations)
            self.assertTrue(
                all(ipaddress.ip_address(host).is_loopback for host in observed_loopback_destinations)
            )

    def test_package_replacement_keeps_seeded_database_outside_owned_files(self) -> None:
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(project["project"]["name"], "synapsys-lab")
        self.assertEqual(project["project"]["dependencies"], [])
        package_data = project["tool"]["setuptools"]["package-data"]["synapsys_lab"]
        installed_bundle = {
            Path(item).name for item in package_data if item.startswith("web/")
        }
        self.assertEqual(installed_bundle, BUNDLE_FILES)
        self.assertFalse(any("sqlite" in item.lower() for item in package_data))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_path = root / "private" / "private-state.sqlite3"
            first_bundle = self._copy_bundle(root / "install-one" / "web")
            second_bundle = self._copy_bundle(root / "install-two" / "web")
            self.assertFalse(state_path.is_relative_to(first_bundle))
            self.assertFalse(state_path.is_relative_to(second_bundle))

            first_store = self._seed_store(state_path)
            first_server = make_server(
                first_store,
                port=0,
                bundle=VerifiedWebBundle.from_directory(first_bundle),
            )
            first_server.server_close()
            preflight = first_store.preflight_update(VALID_MIGRATION)
            self.assertEqual(
                first_store.confirm_update(VALID_MIGRATION, preflight["plan_identity"])["outcome"],
                "applied",
            )
            before_replacement = first_store.snapshot()

            replacement_store = PrivateStateStore(state_path)
            replacement_server = make_server(
                replacement_store,
                port=0,
                bundle=VerifiedWebBundle.from_directory(second_bundle),
            )
            replacement_server.server_close()
            self.assertEqual(replacement_store.snapshot(), before_replacement)

    def test_application_sources_expose_no_prohibited_capability_path(self) -> None:
        banned_import_roots = {
            "asyncio",
            "ctypes",
            "ftplib",
            "requests",
            "socket",
            "ssl",
            "subprocess",
            "telnetlib",
            "urllib3",
            "webbrowser",
        }
        banned_calls = {
            "compile",
            "eval",
            "exec",
            "importlib.import_module",
            "os.popen",
            "os.system",
        }
        banned_text_parts = (
            ("ht" + "tp://").lower(),
            ("ht" + "tps://").lower(),
            ("navigator" + ".gpu").lower(),
            ("service" + "worker").lower(),
            ("web" + "gl").lower(),
            ("web" + "gpu").lower(),
        )
        violations: list[str] = []

        def dotted_name(node: ast.AST) -> str:
            parts: list[str] = []
            while isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            if isinstance(node, ast.Name):
                parts.append(node.id)
            return ".".join(reversed(parts))

        for path in SOURCE_ROOT.glob("*.py"):
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".", 1)[0] in banned_import_roots:
                            violations.append(f"{path.name}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".", 1)[0] in banned_import_roots:
                        violations.append(f"{path.name}: from {node.module}")
                elif isinstance(node, ast.Call):
                    call = dotted_name(node.func)
                    if call in banned_calls or call.startswith("subprocess."):
                        violations.append(f"{path.name}: call {call}")
            lowered = source.lower()
            for token in banned_text_parts:
                if token in lowered:
                    violations.append(f"{path.name}: prohibited token")

        for name in ("app.js", "index.html", "styles.css"):
            lowered = (WEB_ROOT / name).read_text(encoding="utf-8").lower()
            for token in banned_text_parts:
                if token in lowered:
                    violations.append(f"web/{name}: prohibited token")

        self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
