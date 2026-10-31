"""Synthetic read-only contract tests; no SynapSyS runtime or private data."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import unittest

from synapsys_lab.incident_receipts import MAX_BYTES, project_incident_receipt


ID = "incident-0123456789abcdef0123456789abcdef"
NAME = ID + ".json"
SOURCE = "12345678-1234-5678-9abc-123456789abc"
CANARY = "SYNTHETIC_PRIVATE_PATH_SECRET_CANARY"


def canonical_hash(document, version):
    basis = {key: value for key, value in document.items() if key != "receipt_sha256"}
    canonical = json.dumps(basis, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, allow_nan=False).encode("utf-8")
    return sha256(("synapsys-incident-receipt-" + version + "\0").encode("ascii")
                  + canonical).hexdigest()


def example(version="v2"):
    date = datetime(2026, 10, 25, tzinfo=timezone.utc)
    fields = {
        "contract": "synapsys.incident_receipt." + version,
        "incident_id": ID,
        "created_at": date.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": (date + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "severity": "HIGH",
        "taxonomy": "PERSISTENCE_FAILURE",
        "classification": "REDACTED_SECURITY_EVIDENCE",
        "retention": "TTL_30_DAYS",
        "receipt_sha256": "",
    }
    if version == "v2":
        fields.update({
            "execution_id": "run-1234", "operation_id": "step-1234",
            "parent_incident_id": None,
            "component": "integration.w1", "stage": "node_probe.result",
            "relationship": "PRIMARY", "elapsed_ms": None, "revision": None,
            "environment": "UNAVAILABLE",
            "exception_chain": [{"module": "synthetic", "type": CANARY,
                                 "link": "outer", "message_state": "NOT_COLLECTED",
                                 "errno": None}],
            "traceback": [], "process": None, "evidence": [],
            "limitations": [],
        })
    else:
        fields.update({
            "artifact_sha256": None, "attempted_transition": "synthetic",
            "environment": {"build_revision": "synthetic", "machine": CANARY,
                            "os": "linux", "package_version": "0",
                            "python_implementation": "CPython",
                            "python_version": "3.13"},
            "exception_chain": [], "input_sha256": None, "model": None,
            "provider": None, "revision": None, "stage": "synthetic",
            "state": None, "traceback": [],
        })
    fields["receipt_sha256"] = canonical_hash(fields, version)
    return fields


def encode(document):
    return json.dumps(document, sort_keys=True, ensure_ascii=False).encode("utf-8")


def project(document, *, filename=NAME, source_id=SOURCE):
    return project_incident_receipt(filename, encode(document), source_id=source_id)


class IncidentProjectionTests(unittest.TestCase):
    def test_v2_known_contract_metadata_without_raw_evidence(self):
        document = example()
        original = deepcopy(document)
        out = project(document)
        self.assertEqual(document, original)
        self.assertEqual(out["format"], "incident-v2")
        self.assertEqual(out["source_id"], SOURCE)
        self.assertEqual(out["incident_id"], ID)
        self.assertEqual(out["created_at"], "2026-10-25T00:00:00Z")
        self.assertEqual(out["component"], "integration.w1")
        self.assertEqual(out["stage"], "node_probe.result")
        self.assertEqual(out["taxonomy"], "PERSISTENCE_FAILURE")
        self.assertEqual(out["severity"], "HIGH")
        self.assertEqual(out["relationship"], "PRIMARY")
        self.assertEqual(out["correlation"]["operation_id"], "step-1234")
        self.assertEqual(out["evidence_status"], "UNVERIFIED")
        self.assertEqual(out["validation_scope"], "OUTER_HEADER_AND_DIGEST_ONLY")
        self.assertTrue(out["declared_hash_matches"])
        self.assertEqual(out["diagnostics"], [])
        self.assertNotIn(CANARY, json.dumps(out))
        self.assertEqual(out["source_bytes_sha256"], sha256(encode(document)).hexdigest())

    def test_v1_compatibility_keeps_no_free_text_and_no_correlation(self):
        out = project(example("v1"))
        self.assertEqual(out["format"], "incident-v1")
        self.assertTrue(out["declared_hash_matches"])
        self.assertEqual(out["diagnostics"], [])
        self.assertIsNone(out["component"])
        self.assertIsNone(out["relationship"])
        self.assertEqual(out["correlation"], {
            "execution_id": None, "operation_id": None,
            "parent_incident_id": None,
        })
        self.assertNotIn(CANARY, json.dumps(out))

    def test_hash_is_domain_separated_by_version(self):
        document = example("v2")
        document["receipt_sha256"] = canonical_hash(document, "v1")
        out = project(document)
        self.assertFalse(out["declared_hash_matches"])
        self.assertIn("HASH_MISMATCH", out["diagnostics"])

    def test_tampering_preserves_unverified_state(self):
        document = example()
        document["severity"] = "CRITICAL"
        out = project(document)
        self.assertEqual(out["severity"], "CRITICAL")
        self.assertFalse(out["declared_hash_matches"])
        self.assertEqual(out["evidence_status"], "UNVERIFIED")

    def test_filename_must_match_receipt_id(self):
        out = project(example(), filename="incident-ffffffffffffffffffffffffffffffff.json")
        self.assertIn("FILENAME_ID_MISMATCH", out["diagnostics"])
        self.assertIsNone(out["incident_id"])

    def test_path_does_not_acquire_file_authority(self):
        out = project(example(), filename="../../" + NAME)
        self.assertIn("UNSUPPORTED_FILENAME", out["diagnostics"])

    def test_wrong_source_identity_is_rejected(self):
        out = project(example(), source_id="not-a-uuid")
        self.assertIn("INVALID_SOURCE_ID", out["diagnostics"])
        self.assertIsNone(out["source_id"])

    def test_unknown_contract_or_extra_field_is_fail_closed(self):
        doc = example()
        doc["contract"] = "synapsys.incident_receipt.v3"
        self.assertIn("UNSUPPORTED_CONTRACT", project(doc)["diagnostics"])
        doc = example()
        doc["unexpected"] = "value"
        self.assertIn("INVALID_FIELDS", project(doc)["diagnostics"])

    def test_timestamp_and_retention_must_be_consistent(self):
        doc = example()
        doc["expires_at"] = doc["created_at"]
        doc["receipt_sha256"] = canonical_hash(doc, "v2")
        self.assertIn("INVALID_TIMESTAMPS", project(doc)["diagnostics"])
        doc = example()
        doc["retention"] = "FOREVER"
        doc["receipt_sha256"] = canonical_hash(doc, "v2")
        self.assertIn("INVALID_RETENTION", project(doc)["diagnostics"])

    def test_invalid_taxonomy_and_label_never_leak(self):
        doc = example()
        doc["taxonomy"] = CANARY
        doc["stage"] = "/home/user/private"
        doc["receipt_sha256"] = canonical_hash(doc, "v2")
        out = project(doc)
        self.assertIn("INVALID_TAXONOMY", out["diagnostics"])
        self.assertIn("INVALID_LABEL", out["diagnostics"])
        self.assertNotIn(CANARY, json.dumps(out))
        self.assertNotIn("/home/", json.dumps(out))

    def test_v1_stage_free_text_not_projected(self):
        doc = example("v1")
        doc["stage"] = "/home/private/" + CANARY
        doc["receipt_sha256"] = canonical_hash(doc, "v1")
        out = project(doc)
        self.assertIsNone(out["stage"])
        self.assertNotIn(CANARY, json.dumps(out))

    def test_corrupted_json_duplicate_keys_and_non_finite_values(self):
        for raw in (b"{", b'{"contract":"v1","contract":"v2"}',
                    b'{"x":NaN}', b'{"x":1e999}', b"\xff"):
            with self.subTest(raw=raw[:30]):
                out = project_incident_receipt(NAME, raw, source_id=SOURCE)
                self.assertIn("PARSE_ERROR", out["diagnostics"])
                self.assertFalse(out["declared_hash_matches"])

    def test_bytes_limit_and_bad_type(self):
        out = project_incident_receipt(NAME, b"x" * (MAX_BYTES + 1), source_id=SOURCE)
        self.assertIn("SIZE_LIMIT", out["diagnostics"])
        self.assertIsNone(out["source_bytes_sha256"])
        bad = project_incident_receipt(NAME, {"secret": CANARY}, source_id=SOURCE)
        self.assertIn("INVALID_RAW_TYPE", bad["diagnostics"])
        self.assertNotIn(CANARY, json.dumps(bad))

    def test_input_not_modified_and_result_serializable(self):
        raw = encode(example())
        out = project_incident_receipt(NAME, raw, source_id=SOURCE)
        self.assertEqual(json.loads(json.dumps(out, allow_nan=False)), out)
        self.assertEqual(out["diagnostics"], sorted(set(out["diagnostics"])))
        self.assertFalse(any(name in out for name in (
            "traceback", "evidence", "process", "environment",
            "exception_chain", "provider", "model", "raw",
        )))


if __name__ == "__main__":
    unittest.main()
