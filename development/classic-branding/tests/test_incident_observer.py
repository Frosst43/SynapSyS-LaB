"""Synthetic integration tests for closed private incident ingestion.

No SynapSyS process, service, network, host secrets, or training is involved.
These tests are not execution evidence until run by a qualified verifier.
"""

from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from synapsys_lab import safe_ingestion as ingestion
from synapsys_lab.incident_observer import consume_incident_receipts, _identity
from synapsys_lab.local_auth import AuthenticationError, LocalSecurity, read_access_code
from synapsys_lab.observer_state import ObserverStateStore
from synapsys_lab.state import PrivateStateStore


INCIDENT_ID = "incident-0123456789abcdef0123456789abcdef"
FILE = INCIDENT_ID + ".json"
CANARY = "SYNTHETIC_PRIVATE_DATA_DO_NOT_EXPOSE"
SOURCE_FAMILY = "incident_receipts"
TIME = "2026-10-25T00:00:00Z"
EXPIRES = "2026-11-24T00:00:00Z"


def digest(document, version="v2"):
    source = {key: value for key, value in document.items() if key != "receipt_sha256"}
    raw = json.dumps(source, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":"), allow_nan=False).encode("utf-8")
    return sha256(("synapsys-incident-receipt-" + version + "\0").encode("ascii")
                  + raw).hexdigest()


def incident(*, severity="HIGH", version="v2"):
    source = {
        "contract": "synapsys.incident_receipt." + version,
        "incident_id": INCIDENT_ID, "created_at": TIME, "expires_at": EXPIRES,
        "taxonomy": "PERSISTENCE_FAILURE", "severity": severity,
        "classification": "REDACTED_SECURITY_EVIDENCE",
        "retention": "TTL_30_DAYS", "receipt_sha256": "",
    }
    if version == "v2":
        source.update({
            "execution_id": "run-1", "operation_id": "operation-1",
            "parent_incident_id": None, "component": "integration.test",
            "stage": "failure.read", "relationship": "PRIMARY",
            "elapsed_ms": None, "revision": None, "environment": "UNAVAILABLE",
            "exception_chain": [{"module": "fake", "type": CANARY, "link": "outer",
                                 "message_state": "NOT_COLLECTED", "errno": None}],
            "traceback": [], "process": None, "evidence": [],
            "limitations": [],
        })
    else:
        source.update({
            "artifact_sha256": None, "attempted_transition": CANARY,
            "environment": {"build_revision": "synthetic", "machine": CANARY,
                            "os": "linux", "package_version": "0",
                            "python_implementation": "CPython", "python_version": "3.13"},
            "exception_chain": [], "input_sha256": None, "model": None,
            "provider": None, "revision": None, "stage": "synthetic",
            "state": CANARY, "traceback": [],
        })
    source["receipt_sha256"] = digest(source, version)
    return json.dumps(source, sort_keys=True).encode("utf-8")


class IncidentObserverIntegrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="lab-incident-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.source = self.base / "producer"
        self.source.mkdir()
        self.private = self.base / "private"
        self.foundation = PrivateStateStore(self.private / "private-state.sqlite3")
        self.foundation.initialize()
        self.foundation_snapshot = self.foundation.snapshot()
        self.store = ObserverStateStore(self.private)
        plan = self.store.preflight()
        self.store.initialize(authorized=True, plan_identity=plan["plan_identity"])
        self.security = LocalSecurity(self.private, clock=lambda: 1000.0)
        self.security.start()
        self.addCleanup(self.security.close)
        challenge, csrf = self.security.challenge()
        self.session = self.security.login(read_access_code(self.private), challenge, csrf)
        self.service = ingestion.SafeIngestion(self.store, self.security)
        self.addCleanup(self.service.close)
        self.clock = [100.0]
        self.budget = ingestion.ReadBudget(clock=lambda: self.clock[0])
        budget_patch = mock.patch.object(ingestion, "_PROCESS_BUDGET", self.budget)
        budget_patch.start()
        self.addCleanup(budget_patch.stop)
        self.source_id = self.register()
        self.entity_id = _identity(self.source_id, FILE)

    def register(self, root=None):
        registration = self.service.register(
            self.session.token, self.session.csrf_token,
            path=str(root or self.source), alias="Synthetic incidents",
            family=SOURCE_FAMILY,
        )
        self.assertEqual(registration["family"], SOURCE_FAMILY)
        return registration["source_id"]

    def write(self, content, name=FILE):
        destination = self.source / name
        destination.write_bytes(content)
        return destination

    def cycle(self, source_id=None, consume=consume_incident_receipts):
        return self.service.cycle(
            self.session.token, self.session.csrf_token, source_id or self.source_id,
            consume=consume,
        )

    def advance(self):
        self.clock[0] += 5

    def get(self, entity_id=None, revision=None):
        return self.store.get("report", entity_id or self.entity_id, revision)

    def codes(self, result):
        return {item["code"] for item in result["diagnostics"]}

    def test_v2_persists_only_sanitized_metadata_and_audit(self):
        content = incident()
        source = self.write(content)
        before = (source.stat().st_mode, source.stat().st_size,
                  sha256(source.read_bytes()).hexdigest())
        outcome = self.cycle()
        self.assertEqual(outcome["state"], "OBSERVED")
        self.assertEqual(outcome["records_delivered"], 1)
        saved = self.get()
        self.assertEqual(saved["revision"], 1)
        document = saved["document"]
        self.assertEqual(document["contract"], "synapsys_lab.incident_observation.v1")
        self.assertEqual(document["source_location_key"], self.entity_id)
        self.assertEqual(document["source_sha256"], sha256(content).hexdigest())
        self.assertEqual(document["source_bytes"], len(content))
        self.assertEqual(document["interpretation"], "HEADER_AND_DIGEST_MATCHED_UNVERIFIED")
        self.assertTrue(document["projection"]["declared_hash_matches"])
        self.assertEqual(document["projection"]["evidence_status"], "UNVERIFIED")
        self.assertEqual(document["projection"]["correlation"]["operation_id"], "operation-1")
        serialized = json.dumps(document)
        self.assertNotIn(CANARY, serialized)
        self.assertNotIn(str(self.source), serialized)
        self.assertNotIn(FILE, serialized)
        self.assertNotIn("exception_chain", serialized)
        self.assertNotIn("traceback", serialized)
        self.assertEqual((source.stat().st_mode, source.stat().st_size,
                          sha256(source.read_bytes()).hexdigest()), before)
        self.assertTrue(self.store.verify_integrity())
        self.assertEqual(self.foundation.snapshot(), self.foundation_snapshot)

    def test_restart_and_repeated_unchanged_cycle_are_idempotent(self):
        self.write(incident())
        self.cycle()
        snapshot = self.store.snapshot()
        original = self.get()
        self.advance()
        self.assertEqual(self.cycle()["records_delivered"], 0)
        after_replay = self.store.snapshot()
        # A completed zero-record scan still appends a minimal ingestion audit.
        # Idempotence applies to the report revisions and heads, not that audit.
        self.assertEqual(after_replay["revisions"], snapshot["revisions"])
        self.assertEqual(after_replay["heads"], snapshot["heads"])
        self.assertEqual(self.get(), original)
        self.service.close()
        self.store = ObserverStateStore(self.private)
        self.service = ingestion.SafeIngestion(self.store, self.security)
        self.addCleanup(self.service.close)
        self.advance()
        self.assertEqual(self.cycle()["records_delivered"], 0)
        after_restart = self.store.snapshot()
        self.assertEqual(after_restart["revisions"], snapshot["revisions"])
        self.assertEqual(after_restart["heads"], snapshot["heads"])
        self.assertEqual(self.get(), original)
        self.assertTrue(self.store.verify_integrity())

    def test_content_change_creates_revision_and_keeps_old_evidence(self):
        path = self.write(incident(severity="HIGH"))
        self.cycle()
        first = self.get()
        updated = incident(severity="CRITICAL")
        path.write_bytes(updated)
        os.utime(path, ns=(path.stat().st_atime_ns, path.stat().st_mtime_ns + 2000000000))
        self.advance()
        result = self.cycle()
        self.assertEqual(result["records_delivered"], 1)
        second = self.get()
        self.assertEqual(second["revision"], 2)
        self.assertEqual(second["document"]["projection"]["severity"], "CRITICAL")
        self.assertEqual(self.get(revision=1), first)
        self.assertEqual(self.get(revision=2), second)
        self.assertTrue(self.store.verify_integrity())

    def test_corrupt_modified_receipt_invalidates_latest_projection(self):
        path = self.write(incident())
        self.cycle()
        path.write_bytes(b'{"invalid_json":')
        self.advance()
        result = self.cycle()
        self.assertEqual(result["records_delivered"], 1)
        current = self.get()
        self.assertEqual(current["revision"], 2)
        self.assertEqual(current["document"]["interpretation"], "UNVERIFIED_WITH_DIAGNOSTICS")
        self.assertFalse(current["document"]["projection"]["declared_hash_matches"])
        self.assertIn("PARSE_ERROR", current["document"]["projection"]["diagnostics"])
        self.assertEqual(self.get(revision=1)["document"]["projection"]["evidence_status"],
                         "UNVERIFIED")
        self.assertTrue(self.store.verify_integrity())

    def test_legacy_v1_receipt_stays_unverified(self):
        self.write(incident(version="v1"))
        self.cycle()
        document = self.get()["document"]
        self.assertEqual(document["projection"]["format"], "incident-v1")
        self.assertTrue(document["projection"]["declared_hash_matches"])
        self.assertEqual(document["projection"]["evidence_status"], "UNVERIFIED")
        self.assertNotIn(CANARY, json.dumps(document))

    def test_second_registration_does_not_cross_link_same_incident(self):
        self.write(incident())
        other_id = self.register()
        self.cycle()
        self.advance()
        self.cycle(source_id=other_id)
        other_entity = _identity(other_id, FILE)
        self.assertNotEqual(self.entity_id, other_entity)
        self.assertIsNotNone(self.get(other_entity))
        self.assertEqual(self.get(other_entity)["document"]["source_id"], other_id)
        self.assertTrue(self.store.verify_integrity())

    def test_unallowlisted_and_symlink_sources_never_read(self):
        self.write(incident(), name="other.json")
        self.write(incident(), name=FILE + ".bak")
        result = self.cycle()
        self.assertEqual(result["records_delivered"], 0)
        self.assertIn("FILE_NOT_ALLOWLISTED", self.codes(result))
        self.assertIsNone(self.get())
        # Fresh registration/scan after deleting unapproved files.
        (self.source / "other.json").unlink()
        (self.source / (FILE + ".bak")).unlink()
        outside = self.base / "outside.json"
        outside.write_bytes(incident())
        (self.source / FILE).symlink_to(outside)
        self.advance()
        with mock.patch.object(os, "pread", wraps=os.pread) as pread:
            result = self.cycle()
        self.assertEqual(result["records_delivered"], 0)
        self.assertEqual(pread.call_count, 0)
        self.assertIsNone(self.get())

    def test_oversized_receipt_is_rejected_before_reading(self):
        self.write(b"x" * (256 * 1024 + 1))
        with mock.patch.object(os, "pread", wraps=os.pread) as pread:
            result = self.cycle()
        self.assertEqual(result["records_delivered"], 0)
        self.assertIn("FILE_SIZE_LIMIT", self.codes(result))
        pread.assert_not_called()
        self.assertIsNone(self.get())

    def test_unauthenticated_cycle_never_reads_source(self):
        self.write(incident())
        before = self.store.snapshot()
        with mock.patch.object(os, "pread", wraps=os.pread) as pread:
            with self.assertRaises(AuthenticationError):
                self.service.cycle("invalid", "invalid", self.source_id,
                                   consume=consume_incident_receipts)
        pread.assert_not_called()
        self.assertEqual(self.store.snapshot(), before)

    def test_consumer_failure_rolls_back_report_cursor_and_audit(self):
        self.write(incident())
        before = self.store.snapshot()

        def fail_after_persist(transaction, records):
            consume_incident_receipts(transaction, records)
            raise RuntimeError("synthetic rollback")

        with self.assertRaisesRegex(RuntimeError, "synthetic rollback"):
            self.cycle(consume=fail_after_persist)
        self.assertEqual(self.store.snapshot(), before)
        self.advance()
        result = self.cycle()
        self.assertEqual(result["records_delivered"], 1)
        self.assertIsNotNone(self.get())
        self.assertTrue(self.store.verify_integrity())

    def test_invalid_trusted_record_type_cannot_write(self):
        self.write(incident())
        before = self.store.snapshot()

        def invalid(transaction, records):
            consume_incident_receipts(transaction, ("untrusted",))

        with self.assertRaises(TypeError):
            self.cycle(consume=invalid)
        self.assertEqual(self.store.snapshot(), before)

    def test_policy_and_registration_are_explicit(self):
        root = Path(__file__).resolve().parents[1]
        policy = json.loads((root / "docs" / "ingestion-policy.json").read_text())
        self.assertIn(SOURCE_FAMILY, policy["allowlist"]["families"])
        self.assertNotIn(SOURCE_FAMILY, policy["allowlist"]["generic_rule_families"])
        self.assertEqual(policy["allowlist"]["incident_receipts"]["maximum_file_bytes"],
                         ingestion._INCIDENT_MAX_BYTES)
        self.assertEqual(policy["verification"]["incident_receipts"]["execution_status"],
                         "NOT_EXECUTED")
        self.assertIsNone(self.get())


if __name__ == "__main__":
    unittest.main()
