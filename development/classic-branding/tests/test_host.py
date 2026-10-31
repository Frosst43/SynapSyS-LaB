from __future__ import annotations

from .security_client import HTTPConnection, make_server
import json
from pathlib import Path
import tempfile
import threading
import unittest

from synapsys_lab.state import PrivateStateStore


class HostTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        path = Path(self.temporary_directory.name) / "private-state.sqlite3"
        self.server = make_server(PrivateStateStore(path), port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temporary_directory.cleanup()

    def request(self, path: str, host: str) -> tuple[int, dict[str, object]]:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=2)
        try:
            connection.request("GET", path, headers={"Host": host})
            response = connection.getresponse()
            return response.status, json.loads(response.read().decode("utf-8"))
        finally:
            connection.close()

    def test_server_binds_only_to_loopback_and_reports_required_status(self) -> None:
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        status, payload = self.request(
            "/api/v1/status",
            f"127.0.0.1:{self.port}",
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["api_version"], "1")
        self.assertEqual(payload["identity"], {"name": "SynapSyS-Lab"})
        self.assertIn("installed_version", payload)
        self.assertEqual(payload["health"], {"database": "ok", "status": "ok"})
        self.assertEqual(payload["migration_status"]["schema_version"], 1)
        self.assertEqual(payload["migration_status"]["applied_count"], 0)
        self.assertEqual(payload["audit_events"], [])

    def test_non_loopback_host_header_is_rejected(self) -> None:
        status, payload = self.request("/api/v1/status", "example.invalid")
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"], "non_loopback_host_rejected")

    def test_web_root_has_explicit_foundation_diagnostic(self) -> None:
        status, payload = self.request("/", f"127.0.0.1:{self.port}")
        self.assertEqual(status, 503)
        self.assertEqual(payload["error"], "packaged_web_bundle_not_available")


if __name__ == "__main__":
    unittest.main()
