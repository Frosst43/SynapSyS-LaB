from __future__ import annotations

from .security_client import HTTPConnection, make_server
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock

from synapsys_lab.state import PrivateStateStore


class UpdateAPITests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        path = Path(self.temporary_directory.name) / "private-state.sqlite3"
        self.store = PrivateStateStore(path)
        self.server = make_server(self.store, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temporary_directory.cleanup()

    def post(self, path: str, payload: dict[str, object], host: str | None = None) -> tuple[int, dict[str, object]]:
        body = json.dumps(payload).encode("utf-8")
        connection = HTTPConnection("127.0.0.1", self.port, timeout=2)
        try:
            connection.request(
                "POST",
                path,
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Content-Length": str(len(body)),
                    "Host": host or f"127.0.0.1:{self.port}",
                },
            )
            response = connection.getresponse()
            return response.status, json.loads(response.read().decode("utf-8"))
        finally:
            connection.close()

    def test_two_step_contract_requires_exact_reviewed_identity(self) -> None:
        status, preflight = self.post(
            "/api/v1/updates/preflight",
            {"migration_id": "foundation-v1-to-v2"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(preflight["api_version"], "1")
        self.assertEqual(preflight["outcome"], "ready")
        self.assertTrue(preflight["confirmation_required"])

        before_wrong_confirmation = self.store.snapshot()
        status, rejected = self.post(
            "/api/v1/updates/confirm",
            {
                "migration_id": "foundation-v1-to-v2",
                "plan_identity": "wrong",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(rejected["outcome"], "rejected")
        self.assertEqual(self.store.snapshot(), before_wrong_confirmation)

        status, applied = self.post(
            "/api/v1/updates/confirm",
            {
                "migration_id": "foundation-v1-to-v2",
                "plan_identity": preflight["plan_identity"],
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(applied["outcome"], "applied")

        snapshot = self.store.snapshot()
        status, replay = self.post(
            "/api/v1/updates/confirm",
            {
                "migration_id": "foundation-v1-to-v2",
                "plan_identity": preflight["plan_identity"],
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(replay["outcome"], "already_applied")
        self.assertEqual(self.store.snapshot(), snapshot)

    def test_invalid_packaged_plan_is_rejected_without_persistence(self) -> None:
        before = self.store.snapshot()
        status, payload = self.post(
            "/api/v1/updates/preflight",
            {"migration_id": "invalid-schema-jump-v1-to-v3"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["outcome"], "rejected")
        self.assertFalse(payload["allowed"])
        self.assertEqual(self.store.snapshot(), before)

    def test_update_endpoints_reject_non_loopback_host_and_extra_input(self) -> None:
        status, payload = self.post(
            "/api/v1/updates/preflight",
            {"migration_id": "foundation-v1-to-v2"},
            host="example.invalid",
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"], "non_loopback_host_rejected")

        status, payload = self.post(
            "/api/v1/updates/preflight",
            {"migration_id": "foundation-v1-to-v2", "source": "remote"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"], "request_shape_invalid")

    def test_local_database_errors_return_controlled_json_without_mutation(self) -> None:
        before = self.store.snapshot()
        cases = (
            (
                "preflight_update",
                "/api/v1/updates/preflight",
                {"migration_id": "foundation-v1-to-v2"},
            ),
            (
                "confirm_update",
                "/api/v1/updates/confirm",
                {
                    "migration_id": "foundation-v1-to-v2",
                    "plan_identity": "a" * 64,
                },
            ),
        )
        for method_name, path, request in cases:
            with self.subTest(method=method_name):
                with mock.patch.object(
                    self.store,
                    method_name,
                    side_effect=sqlite3.OperationalError("controlled fixture"),
                ):
                    status, payload = self.post(path, request)
                self.assertEqual(status, 500)
                self.assertEqual(
                    payload,
                    {"api_version": "1", "error": "local_state_unavailable"},
                )
                self.assertEqual(self.store.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
