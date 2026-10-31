"""Synthetic persistence tests; execution evidence belongs to the trusted runtime."""

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock
from uuid import uuid4

from synapsys_lab import observer_state as module
from synapsys_lab.observer_state import ObserverStateStore, execution_identity
from synapsys_lab.private_recovery import canonical_bytes, inspect_backup, prepare_recovery
from synapsys_lab.state import PrivateStateBoundaryError, PrivateStateStore


class ObserverPersistenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "private"
        self.foundation = PrivateStateStore(self.root / "private-state.sqlite3")
        self.foundation.initialize()
        with closing(sqlite3.connect(self.foundation.database_path)) as connection, connection:
            connection.execute("INSERT INTO private_state VALUES (?, ?, ?, ?)",
                               ("synthetic", 1, '{"value":17}', "2026-01-01T00:00:00Z"))
        self.foundation_before = self.foundation.snapshot()
        self.foundation_bytes = self.foundation.database_path.read_bytes()
        self.store = ObserverStateStore(self.root)

    def initialize(self):
        plan = self.store.preflight()
        return self.store.initialize(authorized=True, plan_identity=plan["plan_identity"])

    def test_preflight_and_unauthorized_bootstrap_do_not_create_observer_state(self):
        before = sorted(path.name for path in self.root.iterdir())
        first = self.store.preflight()
        self.assertEqual(first, self.store.preflight())
        with self.assertRaises(PermissionError):
            self.store.initialize()
        with self.assertRaises(PermissionError):
            self.store.initialize(authorized=1, plan_identity=first["plan_identity"])
        self.assertEqual(sorted(path.name for path in self.root.iterdir()), before)
        self.assertFalse(self.store.database_path.exists())
        self.assertEqual(self.foundation.snapshot(), self.foundation_before)
        self.assertEqual(self.foundation.database_path.read_bytes(), self.foundation_bytes)

    def test_bootstrap_backs_up_foundation_and_reopens_without_mutation(self):
        result = self.initialize()
        self.assertEqual(result["outcome"], "initialized")
        self.assertFalse(result["package_installed"])
        receipt = inspect_backup(self.root, result["backup_id"])
        self.assertEqual(receipt["schema_versions"], {"foundation": 1, "observer": None})
        self.assertEqual(receipt["snapshot_sha256"]["foundation"], hashlib.sha256(
            canonical_bytes(self.foundation_before)).hexdigest())
        before = self.store.snapshot()
        self.assertEqual(len(before["audit"]), 1)
        self.assertEqual(len(before["migrations"]), 1)
        self.assertEqual(before["migrations"][0]["backup_id"], result["backup_id"])
        self.assertEqual(before["migrations"][0]["audit_sequence"], before["audit"][0]["sequence"])
        self.assertEqual(ObserverStateStore(self.root).initialize()["outcome"], "already_initialized")
        self.assertEqual(self.store.snapshot(), before)
        self.assertEqual(self.foundation.snapshot(), self.foundation_before)
        self.assertEqual(self.foundation.database_path.read_bytes(), self.foundation_bytes)
        with closing(sqlite3.connect(self.foundation.database_path)) as connection:
            tables = {row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        self.assertEqual(tables, {"app_metadata", "private_state", "migration_history", "audit_events"})
        self.assertTrue(self.store.verify_integrity())

    def test_stale_review_and_unknown_schema_fail_closed(self):
        old = self.store.preflight()
        plan = self.foundation.preflight_update("foundation-v1-to-v2")
        self.assertEqual(self.foundation.confirm_update("foundation-v1-to-v2", plan["plan_identity"])["outcome"], "applied")
        with self.assertRaises(ValueError):
            self.store.initialize(authorized=True, plan_identity=old["plan_identity"])
        self.assertFalse(self.store.database_path.exists())
        self.initialize()
        with closing(sqlite3.connect(self.store.database_path)) as connection, connection:
            connection.execute("UPDATE observer_metadata SET value='999' WHERE key='observer_schema_version'")
        before = self.store.database_path.read_bytes()
        with self.assertRaises(PrivateStateBoundaryError):
            self.store.initialize(authorized=True)
        self.assertEqual(self.store.database_path.read_bytes(), before)

    def test_a10_replay_and_restart_preserve_execution_test_counts_and_revisions(self):
        self.initialize()
        source = str(uuid4())
        execution = execution_identity(source, "fixture/1", "native-1")
        self.assertEqual(execution, execution_identity(source, "fixture/1", "native-1"))
        self.assertNotEqual(execution, execution_identity(str(uuid4()), "fixture/1", "native-1"))
        document = {"state": "UNKNOWN", "source_id": source, "adapter_id": "fixture/1",
                    "diagnostics": ["synthetic_storage_fixture"]}
        with self.store.transaction() as transaction:
            first = transaction.put("execution", execution, document)
            transaction.put("test", "synthetic-test", {"state": "SKIPPED"})
        stable = self.store.snapshot()
        for store in (self.store, self.store, ObserverStateStore(self.root)):
            with store.transaction() as transaction:
                replay = transaction.put("execution", execution, document)
                transaction.put("test", "synthetic-test", {"state": "SKIPPED"})
            self.assertFalse(replay["changed"])
            self.assertEqual(replay["revision"], first["revision"])
            self.assertEqual(replay["content_sha256"], first["content_sha256"])
            self.assertEqual(store.snapshot(), stable)
        self.assertEqual(len(stable["heads"]), 2)
        self.assertEqual(len(stable["revisions"]), 2)

    def test_a36_revisions_hashes_and_audit_order_survive_restart_without_rewinding(self):
        self.initialize()
        with self.store.transaction() as transaction:
            first = transaction.put("execution", "run", {"state": "UNKNOWN"})
        with self.store.transaction() as transaction:
            second = transaction.put("execution", "run", {"state": "BLOCKED"})
        self.assertEqual((first["revision"], second["revision"]), (1, 2))
        before = self.store.snapshot()
        replacement = ObserverStateStore(self.root)
        with replacement.transaction() as transaction:
            replay = transaction.put("execution", "run", {"state": "UNKNOWN"})
        self.assertFalse(replay["changed"])
        self.assertEqual(replacement.get("execution", "run")["document"]["state"], "BLOCKED")
        self.assertEqual(replacement.get("execution", "run", 1)["document"]["state"], "UNKNOWN")
        self.assertEqual(replacement.snapshot(), before)
        self.assertTrue(replacement.verify_integrity())
        self.assertEqual(self.foundation.snapshot(), self.foundation_before)

    def test_a43_private_mutation_and_audit_commit_or_rollback_together(self):
        self.initialize()
        before = self.store.snapshot()
        escaped = None
        with self.assertRaisesRegex(RuntimeError, "synthetic failure"):
            with self.store.transaction() as transaction:
                escaped = transaction
                transaction.put("execution", "run", {"state": "UNKNOWN"})
                transaction.audit("request-1", "ingestion", {"count": 1})
                raise RuntimeError("synthetic failure")
        self.assertEqual(self.store.snapshot(), before)
        with self.assertRaisesRegex(RuntimeError, "expired"):
            escaped.audit("late", "shutdown", {})
        with self.store.transaction() as transaction:
            result = transaction.put("execution", "run", {"state": "UNKNOWN"})
            transaction.audit("request-1", "ingestion", {"count": 1})
        after = self.store.snapshot()
        self.assertTrue(result["changed"])
        self.assertEqual(len(after["audit"]), len(before["audit"]) + 2)
        with self.store.transaction() as transaction:
            transaction.audit("request-1", "ingestion", {"count": 1})
        self.assertEqual(self.store.snapshot(), after)
        with self.assertRaises(ValueError):
            with self.store.transaction() as transaction:
                transaction.audit("request-1", "ingestion", {"count": 2})
        self.assertEqual(self.store.snapshot(), after)
        self.assertTrue(self.store.verify_integrity())

    def test_audit_is_minimal_and_immutable_and_revisions_cannot_be_deleted(self):
        self.initialize()
        before = self.store.snapshot()
        for payload in ({"secret": "synthetic"}, {"path": "/synthetic/private"},
                        {"reason_code": "private text with spaces"}):
            with self.assertRaises(ValueError):
                with self.store.transaction() as transaction:
                    transaction.audit("rejected", "authorization_rejected", payload)
        self.assertEqual(self.store.snapshot(), before)
        with self.store.transaction() as transaction:
            transaction.put("test", "case", {"state": "SKIPPED"})
        before = self.store.snapshot()
        with closing(self.store._connect()) as connection:
            for statement in ("DELETE FROM observer_audit", "UPDATE observer_audit SET actor='lab'",
                              "DELETE FROM observer_revisions", "UPDATE observer_revisions SET revision=7",
                              "DELETE FROM observer_migrations"):
                with self.assertRaises(sqlite3.IntegrityError):
                    connection.execute(statement)
                connection.rollback()
        self.assertEqual(self.store.snapshot(), before)
        self.assertLessEqual(len(self.store.audit_page(limit=1)), 1)
        with self.assertRaises(ValueError):
            self.store.audit_page(limit=101)

    def test_foundation_and_observer_backups_prepare_compatible_recovery_without_replacement(self):
        self.initialize()
        with self.store.transaction() as transaction:
            transaction.put("execution", "run", {"state": "UNKNOWN"})
        observer_before = self.store.snapshot()
        receipt = self.store.backup(authorized=True)
        with self.store.transaction() as transaction:
            transaction.put("execution", "run", {"state": "BLOCKED"})
        live_before = self.store.snapshot()
        with self.assertRaises(PermissionError):
            prepare_recovery(self.root, receipt["backup_id"])
        recovery = prepare_recovery(self.root, receipt["backup_id"], authorized=True,
                                    observer_versions=())
        recovered_root = self.root / recovery["recovery_reference"]
        self.assertFalse(recovery["live_state_replaced"])
        self.assertFalse(recovery["package_installed"])
        recovered_foundation = PrivateStateStore(recovered_root / "private-state.sqlite3")
        recovered_foundation.initialize()
        self.assertEqual(recovered_foundation.snapshot(), self.foundation_before)
        self.assertEqual(ObserverStateStore(recovered_root).snapshot(), observer_before)
        self.assertEqual(self.store.snapshot(), live_before)
        self.assertEqual(self.foundation.snapshot(), self.foundation_before)
        with self.assertRaises(PrivateStateBoundaryError):
            prepare_recovery(self.root, receipt["backup_id"], authorized=True, foundation_versions=(2,))
        with self.assertRaises(PrivateStateBoundaryError):
            inspect_backup(self.root, "../other")
        backup_file = self.root / "backups" / receipt["backup_id"] / "observer-state.sqlite3"
        with backup_file.open("ab") as output:
            output.write(b"synthetic-corruption")
        with self.assertRaises(PrivateStateBoundaryError):
            prepare_recovery(self.root, receipt["backup_id"], authorized=True)
        self.assertEqual(self.store.snapshot(), live_before)

    def test_bootstrap_backup_failure_leaves_foundation_intact_and_observer_absent(self):
        plan = self.store.preflight()
        with mock.patch.object(module, "create_backup", side_effect=OSError("synthetic disk failure")):
            with self.assertRaises(OSError):
                self.store.initialize(authorized=True, plan_identity=plan["plan_identity"])
        self.assertFalse(self.store.database_path.exists())
        self.assertEqual(self.foundation.snapshot(), self.foundation_before)
        self.assertEqual(self.foundation.database_path.read_bytes(), self.foundation_bytes)

    def test_symlinks_hardlinks_and_unsafe_sidecars_are_rejected(self):
        external = self.root.parent / "external"
        external.write_bytes(b"synthetic external bytes")
        external.chmod(0o600)
        self.store.database_path.symlink_to(external)
        with self.assertRaises(PrivateStateBoundaryError):
            self.store.preflight()
        self.store.database_path.unlink()
        os.link(external, self.store.database_path)
        with self.assertRaises(PrivateStateBoundaryError):
            self.store.preflight()
        self.store.database_path.unlink()
        self.initialize()
        sidecar = Path(str(self.store.database_path) + "-journal")
        sidecar.symlink_to(external)
        with self.assertRaises(PrivateStateBoundaryError):
            self.store.snapshot()
        self.assertEqual(external.read_bytes(), b"synthetic external bytes")

    def test_connection_ownership_includes_setup_read_write_and_commit_failures(self):
        self.initialize()
        real_connect = sqlite3.connect
        connections = []
        failure = {"prefix": None, "commit": False}

        class Tracked(sqlite3.Connection):
            close_calls = 0
            transaction_at_close = None

            def execute(self, sql, *args, **kwargs):
                if failure["prefix"] and sql.startswith(failure["prefix"]):
                    raise sqlite3.OperationalError("synthetic SQL failure")
                return super().execute(sql, *args, **kwargs)

            def commit(self):
                if failure["commit"]:
                    raise sqlite3.OperationalError("synthetic commit failure")
                return super().commit()

            def close(self):
                self.transaction_at_close = self.in_transaction
                super().close()
                self.close_calls += 1

        def connect(*args, **kwargs):
            connection = real_connect(*args, factory=Tracked, **kwargs)
            connections.append(connection)
            return connection

        before = self.store.snapshot()
        with mock.patch.object(module.sqlite3, "connect", side_effect=connect):
            self.store.snapshot()
            for prefix in ("PRAGMA foreign_keys", "SELECT * FROM observer_revisions"):
                failure["prefix"] = prefix
                with self.assertRaises(sqlite3.OperationalError):
                    self.store.snapshot()
                failure["prefix"] = None
            for prefix, commit in (("INSERT INTO observer_revisions", False), (None, True)):
                failure.update(prefix=prefix, commit=commit)
                with self.assertRaises(sqlite3.OperationalError):
                    with self.store.transaction() as transaction:
                        transaction.put("execution", "failure-case", {"state": "UNKNOWN"})
                failure.update(prefix=None, commit=False)
            self.assertEqual(self.store.snapshot(), before)
        self.assertTrue(connections)
        for connection in connections:
            self.assertEqual(connection.close_calls, 1)
            self.assertFalse(connection.transaction_at_close)
            with self.assertRaises(sqlite3.ProgrammingError):
                sqlite3.Connection.execute(connection, "SELECT 1")

    def test_policy_metadata_matches_implementation_and_preserved_baseline_hashes(self):
        root = Path(__file__).resolve().parents[1]
        policy = json.loads((root / "docs" / "observer-state-policy.json").read_text())
        self.assertEqual(policy["schema_version"], module.SCHEMA_VERSION)
        self.assertEqual(policy["policy_version"], module.POLICY_VERSION)
        self.assertEqual(set(policy["entity_kinds"]), module.KINDS)
        self.assertEqual(set(policy["audit_event_types"]), module.EVENT_TYPES)
        for path, expected in policy["preserved_foundation_files"].items():
            self.assertEqual(hashlib.sha256((root / path).read_bytes()).hexdigest(), expected)


if __name__ == "__main__":
    unittest.main()
