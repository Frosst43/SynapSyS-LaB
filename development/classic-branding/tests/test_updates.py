from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

from synapsys_lab.state import PrivateStateStore
from synapsys_lab.updates import get_packaged_plan, packaged_plan_ids


VALID_MIGRATION = "foundation-v1-to-v2"
INVALID_MIGRATION = "invalid-schema-jump-v1-to-v3"


class UpdateEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.path = Path(self.temporary_directory.name) / "private-state.sqlite3"
        self.store = PrivateStateStore(self.path)
        self.store.initialize()
        with sqlite3.connect(self.path) as connection:
            connection.execute(
                "INSERT INTO private_state(record_key, schema_version, value_json, updated_at) "
                "VALUES (?, ?, ?, ?)",
                ("preserved", 1, '{"nested":{"value":7}}', "2026-01-01T00:00:00Z"),
            )

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_plan_identity_is_stable_and_registry_is_closed(self) -> None:
        first = get_packaged_plan(VALID_MIGRATION)
        second = get_packaged_plan(VALID_MIGRATION)
        self.assertIsNotNone(first)
        self.assertEqual(first.plan_identity, second.plan_identity)
        self.assertEqual(packaged_plan_ids(), (VALID_MIGRATION, INVALID_MIGRATION))
        self.assertIsNone(get_packaged_plan("operator-supplied-plan"))

    def test_preflight_is_read_only_and_valid_confirmation_is_atomic(self) -> None:
        before = self.store.snapshot()
        preflight = self.store.preflight_update(VALID_MIGRATION)
        self.assertEqual(preflight["outcome"], "ready")
        self.assertTrue(preflight["allowed"])
        self.assertTrue(preflight["confirmation_required"])
        self.assertEqual(preflight["preserved_record_count"], 1)
        self.assertEqual(self.store.snapshot(), before)

        result = self.store.confirm_update(VALID_MIGRATION, preflight["plan_identity"])
        self.assertEqual(result["outcome"], "applied")
        self.assertTrue(result["changed"])
        self.assertTrue(result["audit_event_recorded"])

        after = self.store.snapshot()
        self.assertEqual(after["private_state"], before["private_state"])
        self.assertEqual(len(after["migration_history"]), 1)
        self.assertEqual(len(after["audit_events"]), 1)
        self.assertEqual(after["migration_history"][0]["migration_id"], VALID_MIGRATION)
        self.assertEqual(after["audit_events"][0]["migration_id"], VALID_MIGRATION)
        metadata = {row["key"]: row["value"] for row in after["metadata"]}
        self.assertEqual(metadata["private_schema_version"], "2")
        self.assertEqual(metadata["foundation_level"], "v0.0-safe-update")
        details = json.loads(after["audit_events"][0]["details_json"])
        self.assertEqual(details["preserved_record_count"], 1)
        self.assertEqual(details["plan_identity"], preflight["plan_identity"])

    def test_repeated_confirmation_is_idempotent(self) -> None:
        preflight = self.store.preflight_update(VALID_MIGRATION)
        self.store.confirm_update(VALID_MIGRATION, preflight["plan_identity"])
        once = self.store.snapshot()

        replay = self.store.confirm_update(VALID_MIGRATION, preflight["plan_identity"])
        self.assertEqual(replay["outcome"], "already_applied")
        self.assertFalse(replay["changed"])
        self.assertFalse(replay["audit_event_recorded"])
        self.assertEqual(self.store.snapshot(), once)

        repeated_preflight = self.store.preflight_update(VALID_MIGRATION)
        self.assertEqual(repeated_preflight["outcome"], "already_applied")
        self.assertFalse(repeated_preflight["confirmation_required"])
        self.assertEqual(self.store.snapshot(), once)

    def test_reused_migration_id_with_different_plan_identity_fails_closed(self) -> None:
        original = get_packaged_plan(VALID_MIGRATION)
        self.assertIsNotNone(original)
        preflight = self.store.preflight_update(VALID_MIGRATION)
        applied = self.store.confirm_update(
            VALID_MIGRATION,
            preflight["plan_identity"],
        )
        self.assertEqual(applied["outcome"], "applied")
        before = self.store.snapshot()
        changed_plan = replace(
            original,
            description="Different packaged semantics under the same identifier.",
        )

        with mock.patch(
            "synapsys_lab.state.get_packaged_plan",
            return_value=changed_plan,
        ):
            rejected_preflight = self.store.preflight_update(VALID_MIGRATION)
            rejected_confirmation = self.store.confirm_update(
                VALID_MIGRATION,
                changed_plan.plan_identity,
            )

        self.assertEqual(rejected_preflight["outcome"], "rejected")
        self.assertFalse(rejected_preflight["allowed"])
        self.assertEqual(
            rejected_preflight["diagnostics"][0]["code"],
            "migration_lineage_mismatch",
        )
        self.assertEqual(rejected_confirmation["outcome"], "rejected")
        self.assertFalse(rejected_confirmation["changed"])
        self.assertEqual(
            rejected_confirmation["diagnostics"][0]["code"],
            "migration_lineage_mismatch",
        )
        self.assertEqual(self.store.snapshot(), before)

    def test_invalid_plan_and_wrong_identity_leave_database_unchanged(self) -> None:
        before = self.store.snapshot()
        invalid = self.store.preflight_update(INVALID_MIGRATION)
        self.assertEqual(invalid["outcome"], "rejected")
        self.assertFalse(invalid["allowed"])
        self.assertIn("schema_transition_not_sequential", {item["code"] for item in invalid["diagnostics"]})
        self.assertEqual(self.store.snapshot(), before)

        rejected = self.store.confirm_update(VALID_MIGRATION, "not-the-reviewed-identity")
        self.assertEqual(rejected["outcome"], "rejected")
        self.assertEqual(rejected["diagnostics"][0]["code"], "plan_identity_mismatch")
        self.assertEqual(self.store.snapshot(), before)

    def test_stale_confirmation_does_not_mutate_state(self) -> None:
        preflight = self.store.preflight_update(VALID_MIGRATION)
        with sqlite3.connect(self.path) as connection:
            connection.execute(
                "UPDATE app_metadata SET value = '2' WHERE key = 'private_schema_version'"
            )
        before_confirmation = self.store.snapshot()
        result = self.store.confirm_update(VALID_MIGRATION, preflight["plan_identity"])
        self.assertEqual(result["outcome"], "stale_preflight")
        self.assertFalse(result["changed"])
        self.assertEqual(self.store.snapshot(), before_confirmation)

    def test_audit_failure_rolls_back_state_history_and_metadata(self) -> None:
        preflight = self.store.preflight_update(VALID_MIGRATION)
        with sqlite3.connect(self.path) as connection:
            connection.execute(
                "CREATE TRIGGER reject_test_audit BEFORE INSERT ON audit_events "
                "BEGIN SELECT RAISE(ABORT, 'test audit rejection'); END"
            )
        before = self.store.snapshot()
        result = self.store.confirm_update(VALID_MIGRATION, preflight["plan_identity"])
        self.assertEqual(result["outcome"], "transaction_rolled_back")
        self.assertFalse(result["changed"])
        self.assertFalse(result["audit_event_recorded"])
        self.assertEqual(self.store.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
