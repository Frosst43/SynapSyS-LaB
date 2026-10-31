from __future__ import annotations

import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest

from synapsys_lab.config import DEFAULT_CONFIG
from synapsys_lab.state import PrivateStateBoundaryError, PrivateStateStore


class FoundationTests(unittest.TestCase):
    def test_configuration_is_loopback_and_state_location_is_stable(self) -> None:
        self.assertEqual(DEFAULT_CONFIG.bind_host, "127.0.0.1")
        self.assertEqual(DEFAULT_CONFIG.port, 8765)
        path = DEFAULT_CONFIG.state_path(
            environ={"XDG_DATA_HOME": "/var/tmp/example-data"},
            home=Path("/ignored"),
        )
        self.assertEqual(
            path,
            Path("/var/tmp/example-data/synapsys-lab/private-state.sqlite3"),
        )
        fallback = DEFAULT_CONFIG.state_path(environ={}, home=Path("/home/tester"))
        self.assertEqual(
            fallback,
            Path("/home/tester/.local/share/synapsys-lab/private-state.sqlite3"),
        )

    def test_initialization_is_deterministic_and_preserves_private_records(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state" / "private-state.sqlite3"
            store = PrivateStateStore(path)
            store.initialize()
            first = store.snapshot()
            self.assertEqual(
                {row["key"]: row["value"] for row in first["metadata"]},
                {"private_schema_version": "1", "product_name": "SynapSyS-Lab"},
            )
            self.assertEqual(first["private_state"], [])
            self.assertEqual(first["migration_history"], [])
            self.assertEqual(first["audit_events"], [])

            with sqlite3.connect(path) as connection:
                connection.execute(
                    "INSERT INTO private_state "
                    "(record_key, schema_version, value_json, updated_at) "
                    "VALUES (?, ?, ?, ?)",
                    ("preserved", 1, '{"value":7}', "2026-01-01T00:00:00Z"),
                )
            before_reinitialization = store.snapshot()
            store.initialize()
            self.assertEqual(store.snapshot(), before_reinitialization)

            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_schema_contains_only_foundation_entities(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private-state.sqlite3"
            store = PrivateStateStore(path)
            store.initialize()
            with sqlite3.connect(path) as connection:
                tables = {
                    row[0]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master "
                        "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
                    )
                }
            self.assertEqual(
                tables,
                {"app_metadata", "private_state", "migration_history", "audit_events"},
            )

    def test_unsupported_existing_schema_is_rejected_without_change(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private-state.sqlite3"
            store = PrivateStateStore(path)
            store.initialize()
            with sqlite3.connect(path) as connection:
                connection.execute(
                    "UPDATE app_metadata SET value = '999' "
                    "WHERE key = 'private_schema_version'"
                )
            before = path.read_bytes()

            with self.assertRaises(PrivateStateBoundaryError):
                store.initialize()
            with self.assertRaises(PrivateStateBoundaryError):
                store.status_payload("1", "0.0.0")

            self.assertEqual(path.read_bytes(), before)

    def test_database_and_application_directory_symlinks_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            external = root / "external.sqlite3"
            external.write_bytes(b"external-private-data")
            linked_database = root / "state" / "private-state.sqlite3"
            linked_database.parent.mkdir()
            linked_database.symlink_to(external)

            with self.assertRaises(PrivateStateBoundaryError):
                PrivateStateStore(linked_database).initialize()
            self.assertEqual(external.read_bytes(), b"external-private-data")

            real_directory = root / "real-state"
            real_directory.mkdir()
            linked_directory = root / "linked-state"
            linked_directory.symlink_to(real_directory, target_is_directory=True)
            with self.assertRaises(PrivateStateBoundaryError):
                PrivateStateStore(
                    linked_directory / "private-state.sqlite3"
                ).initialize()
            self.assertEqual(list(real_directory.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
