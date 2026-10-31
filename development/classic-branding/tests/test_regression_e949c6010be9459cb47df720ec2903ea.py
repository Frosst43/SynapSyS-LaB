"""LAB-VM-01: SQLite ownership must end before garbage collection."""

from contextlib import closing
from dataclasses import replace
import gc
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

from synapsys_lab import state
from synapsys_lab.updates import get_packaged_plan


VALID = "foundation-v1-to-v2"
INVALID = "invalid-schema-jump-v1-to-v3"


class TrackedConnection(sqlite3.Connection):
    """Retain real SQLite behavior while observing explicit resource release."""

    fail_sql = None
    fail_row_factory = False
    fail_commit = False
    close_calls = 0
    transaction_at_close = None

    def __setattr__(self, name, value):
        if name == "row_factory" and self.fail_row_factory:
            raise RuntimeError("injected row factory failure")
        super().__setattr__(name, value)

    def execute(self, statement, *args, **kwargs):
        if self.fail_sql and statement.strip().startswith(self.fail_sql):
            raise sqlite3.OperationalError("injected statement failure")
        return super().execute(statement, *args, **kwargs)

    def commit(self):
        if self.fail_commit:
            raise sqlite3.OperationalError("injected commit failure")
        return super().commit()

    def close(self):
        self.transaction_at_close = self.in_transaction
        super().close()
        self.close_calls += 1


class ConnectionLifetimeRegressionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name).resolve() / "state" / "private-state.sqlite3"
        self.store = state.PrivateStateStore(self.path)
        self.real_connect = sqlite3.connect
        self.connections = []
        self.fail_sql = None
        self.fail_row_factory = False
        self.fail_commit = False

        was_enabled = gc.isenabled()
        gc.disable()
        self.addCleanup(gc.enable if was_enabled else gc.disable)
        self.addCleanup(self._release_connections)
        patcher = mock.patch.object(state.sqlite3, "connect", self._connect)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.store.initialize()

    def _connect(self, *args, **kwargs):
        connection = self.real_connect(*args, factory=TrackedConnection, **kwargs)
        # Strong references also prevent reference-counting cleanup from passing
        # these assertions accidentally. No collection occurs before assertions.
        self.connections.append(connection)
        connection.fail_sql = self.fail_sql
        connection.fail_row_factory = self.fail_row_factory
        connection.fail_commit = self.fail_commit
        return connection

    def _release_connections(self):
        # Cleanup after assertions also releases leaked handles on the old code.
        for connection in self.connections:
            sqlite3.Connection.close(connection)

    def assert_connections_closed(self):
        self.assertTrue(self.connections)
        for index, connection in enumerate(self.connections):
            with self.subTest(connection=index):
                self.assertEqual(connection.close_calls, 1)
                self.assertIs(connection.transaction_at_close, False)
                with self.assertRaises(sqlite3.ProgrammingError):
                    sqlite3.Connection.execute(connection, "SELECT 1")

    def test_successful_initialization_and_repeated_reads_close_immediately(self):
        self.assert_connections_closed()
        before = self.store.snapshot()
        self.assert_connections_closed()
        self.assertEqual(
            {row["key"]: row["value"] for row in before["metadata"]},
            {"private_schema_version": "1", "product_name": "SynapSyS-Lab"},
        )
        for _ in range(20):
            self.store.initialize()
            self.assert_connections_closed()
            self.assertEqual(self.store.snapshot(), before)
            self.assert_connections_closed()
            status = self.store.status_payload("1", "0.0.0")
            self.assertEqual(status["health"], {"status": "ok", "database": "ok"})
            self.assert_connections_closed()
            self.assertEqual(self.store.preflight_update(VALID)["outcome"], "ready")
            self.assert_connections_closed()
        self.assertEqual(self.store.snapshot(), before)
        self.assert_connections_closed()

    def test_preflight_early_returns_close_without_mutations(self):
        plan = get_packaged_plan(VALID)
        self.assertIsNotNone(plan)
        self.assertEqual(self.store.confirm_update(VALID, plan.plan_identity)["outcome"], "applied")
        before = self.store.snapshot()
        self.assertEqual(self.store.preflight_update(VALID)["outcome"], "already_applied")
        self.assert_connections_closed()
        with mock.patch.object(state, "get_packaged_plan", return_value=replace(plan, description="Different plan")):
            result = self.store.preflight_update(VALID)
        self.assertEqual(result["diagnostics"][0]["code"], "migration_lineage_mismatch")
        self.assert_connections_closed()
        for migration in (INVALID, "unknown"):
            count = len(self.connections)
            self.assertEqual(self.store.preflight_update(migration)["outcome"], "rejected")
            self.assertEqual(len(self.connections), count)
        self.assertEqual(self.store.snapshot(), before)
        self.assert_connections_closed()

    def test_source_version_rejection_closes_connection(self):
        with closing(self.real_connect(self.path)) as connection, connection:
            connection.execute("UPDATE app_metadata SET value = '2' WHERE key = 'private_schema_version'")
        before = self.store.snapshot()
        result = self.store.preflight_update(VALID)
        self.assertEqual(result["diagnostics"][0]["code"], "source_version_mismatch")
        self.assert_connections_closed()
        self.assertEqual(self.store.snapshot(), before)

    def test_connect_configuration_failures_close_before_propagation(self):
        before = self.path.read_bytes()
        cases = (
            ("row_factory", RuntimeError),
            ("PRAGMA foreign_keys", sqlite3.OperationalError),
            ("PRAGMA query_only", sqlite3.OperationalError),
        )
        for stage, error_type in cases:
            with self.subTest(stage=stage):
                self.fail_row_factory = stage == "row_factory"
                self.fail_sql = None if self.fail_row_factory else stage
                count = len(self.connections)
                try:
                    with self.assertRaisesRegex(error_type, "injected"):
                        self.store._connect(query_only=True)
                finally:
                    self.fail_row_factory = False
                    self.fail_sql = None
                self.assertEqual(len(self.connections), count + 1)
                self.assert_connections_closed()
                self.assertEqual(self.path.read_bytes(), before)

    def test_invalid_schema_closes_initialize_and_connect_error_paths(self):
        with closing(self.real_connect(self.path)) as connection, connection:
            connection.execute("UPDATE app_metadata SET value = '999' WHERE key = 'private_schema_version'")
        before = self.path.read_bytes()
        operations = (
            self.store.initialize,
            self.store.snapshot,
            lambda: self.store.status_payload("1", "0.0.0"),
            lambda: self.store.preflight_update(VALID),
        )
        for operation in operations:
            with self.subTest(operation=operation):
                count = len(self.connections)
                with self.assertRaises(state.PrivateStateBoundaryError):
                    operation()
                self.assertEqual(len(self.connections), count + 1)
                self.assert_connections_closed()
                self.assertEqual(self.path.read_bytes(), before)

    def test_read_errors_close_snapshot_status_and_preflight(self):
        before = self.path.read_bytes()
        cases = (
            (self.store.snapshot, "SELECT record_key"),
            (lambda: self.store.status_payload("1", "0.0.0"), "SELECT record_key"),
            (lambda: self.store.preflight_update(VALID), "SELECT COUNT(*)"),
        )
        for operation, prefix in cases:
            with self.subTest(prefix=prefix, operation=operation):
                self.fail_sql = prefix
                try:
                    with self.assertRaisesRegex(sqlite3.OperationalError, "injected"):
                        operation()
                finally:
                    self.fail_sql = None
                self.assert_connections_closed()
                self.assertEqual(self.path.read_bytes(), before)

    def test_initialization_errors_roll_back_before_closing(self):
        for failure in ("insert", "commit"):
            with self.subTest(failure=failure):
                path = self.path.parent / f"failed-{failure}.sqlite3"
                store = state.PrivateStateStore(path)
                self.fail_sql = "INSERT INTO app_metadata" if failure == "insert" else None
                self.fail_commit = failure == "commit"
                try:
                    with self.assertRaisesRegex(sqlite3.OperationalError, "injected"):
                        store.initialize()
                finally:
                    self.fail_sql = None
                    self.fail_commit = False
                self.assert_connections_closed()
                with closing(self.real_connect(path)) as connection:
                    self.assertEqual(connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall(), [])
                store.initialize()
                self.assertEqual(store.status_payload("1", "0.0.0")["migration_status"]["schema_version"], 1)
                self.assert_connections_closed()

    def test_setup_interruption_closes_connection_and_is_not_swallowed(self):
        class SetupInterrupted(BaseException):
            pass

        interruption = SetupInterrupted("injected setup interruption")
        with mock.patch.object(self.store, "_validate_existing_schema", side_effect=interruption):
            with self.assertRaises(SetupInterrupted) as caught:
                self.store._connect()
        self.assertIs(caught.exception, interruption)
        self.assert_connections_closed()


if __name__ == "__main__":
    unittest.main()
