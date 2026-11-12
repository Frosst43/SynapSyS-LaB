"""Synthetic upstream registry drift tests: no GitHub or filesystem reads."""

from copy import deepcopy
from hashlib import sha256
import json
import unittest
from unittest import mock

from synapsys_lab import upstream_registry as module


CANARY = "SYNTHETIC_PRIVATE_PATH_OR_PROMPT_MUST_NOT_LEAK"


def fixture():
    entries = []
    for contract, (path, digest) in module.TRACKED_SCHEMAS.items():
        entries.append({
            "budget_profile": "CONTRACT_STANDARD_V1",
            "consumers": ["distribution:runtime_resource"],
            "declared_contracts": [contract],
            "owner": "integration.hyperia",
            "schema_id": "https://synapsys.local/" + path,
            "schema_limits": {"max_array_items": 30},
            "schema_path": path,
            "schema_sha256": digest,
            "status": "COMPATIBILITY" if contract == "hyperia_project_snapshot.v1" else "ACTIVE",
            "supersedes": [],
        })
    data = {
        "allowed_statuses": ["ACTIVE", "COMPATIBILITY"],
        "budget_profiles": {"CONTRACT_STANDARD_V1": {}},
        "contract": "synapsys.contract_registry.v1",
        "entries": entries,
        "generated_from": "schemas/*.json excluding contract_registry_v1.json",
    }
    return seal(data)


def seal(document):
    document = deepcopy(document)
    document.pop("registry_sha256", None)
    canonical = json.dumps(document, sort_keys=True, ensure_ascii=False,
                           separators=(",", ":"), allow_nan=False).encode("utf-8")
    document["registry_sha256"] = sha256(canonical).hexdigest()
    return document


def encode(document):
    return json.dumps(document, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


class UpstreamRegistryTests(unittest.TestCase):
    def test_synthetic_matching_snapshot_never_certifies_producer(self):
        obj = fixture()
        content = encode(obj)
        with mock.patch.object(module, "BASELINE_REGISTRY_SHA256", obj["registry_sha256"]):
            observed = module.inspect_contract_registry(content)
        self.assertEqual(observed["state"], "BASELINE_MATCHED_UNVERIFIED")
        self.assertEqual(observed["evidence_status"], "UNVERIFIED")
        self.assertEqual(observed["diagnostics"], [])
        self.assertTrue(observed["registry_digest_matches"])
        self.assertTrue(observed["baseline_matches"])
        self.assertEqual(observed["entries_count"], len(module.TRACKED_SCHEMAS))
        self.assertEqual(observed["active_count"], len(module.TRACKED_SCHEMAS) - 1)
        self.assertEqual(observed["compatibility_count"], 1)
        self.assertEqual(set(observed["tracked_schemas"].values()), {"PINNED"})
        self.assertEqual(observed["source_bytes_sha256"], sha256(content).hexdigest())

    def test_known_digest_drift_is_not_a_positive_state(self):
        document = fixture()
        raw = encode(document)
        # A synthetic registry cannot equal the pinned real upstream identity.
        observed = module.inspect_contract_registry(raw)
        self.assertEqual(observed["state"], "DRIFT_UNVERIFIED")
        self.assertTrue(observed["registry_digest_matches"])
        self.assertFalse(observed["baseline_matches"])
        self.assertIn("BASELINE_REGISTRY_DRIFT", observed["diagnostics"])

    def test_changed_tracked_schema_is_reported_without_trusting_it(self):
        document = fixture()
        document["entries"][0]["schema_sha256"] = "a" * 64
        document = seal(document)
        with mock.patch.object(module, "BASELINE_REGISTRY_SHA256", document["registry_sha256"]):
            observed = module.inspect_contract_registry(encode(document))
        self.assertEqual(observed["state"], "DRIFT_UNVERIFIED")
        self.assertIn("TRACKED_SCHEMA_DRIFT", observed["diagnostics"])
        self.assertEqual(observed["tracked_schemas"]["artifact_manifest.v1"], "CHANGED")
        self.assertFalse(any(x == "MISSING" for x in observed["tracked_schemas"].values()))

    def test_missing_tracked_contract_reports_missing_even_if_self_hash_matches(self):
        document = fixture()
        document["entries"][0]["declared_contracts"] = ["unrelated.contract.v1"]
        document = seal(document)
        observed = module.inspect_contract_registry(encode(document))
        self.assertEqual(observed["tracked_schemas"]["artifact_manifest.v1"], "MISSING")
        self.assertIn("TRACKED_SCHEMA_DRIFT", observed["diagnostics"])

    def test_corrupt_digest_invalidates_header_before_tracking(self):
        document = fixture()
        document["registry_sha256"] = "0" * 64
        observed = module.inspect_contract_registry(encode(document))
        self.assertEqual(observed["state"], "INVALID_UNVERIFIED")
        self.assertFalse(observed["registry_digest_matches"])
        self.assertEqual(observed["tracked_schemas"], {})
        self.assertIn("REGISTRY_DIGEST_MISMATCH", observed["diagnostics"])

    def test_duplicate_schema_path_fails_closed(self):
        document = fixture()
        document["entries"].append(deepcopy(document["entries"][0]))
        document = seal(document)
        observed = module.inspect_contract_registry(encode(document))
        self.assertEqual(observed["state"], "INVALID_UNVERIFIED")
        self.assertIn("DUPLICATE_SCHEMA_IDENTITY", observed["diagnostics"])

    def test_source_evidence_does_not_leak_free_text(self):
        document = fixture()
        document["entries"][0]["consumers"].append(CANARY)
        document = seal(document)
        observed = module.inspect_contract_registry(encode(document))
        output = json.dumps(observed)
        self.assertNotIn(CANARY, output)
        self.assertNotIn("consumers", output)
        self.assertEqual(observed["evidence_status"], "UNVERIFIED")

    def test_invalid_paths_and_unknown_status_are_rejected(self):
        for key, value in (("schema_path", "../private/" + CANARY + ".json"),
                           ("status", "VERIFIED_PASS"),
                           ("schema_id", "file:///etc/passwd")):
            with self.subTest(key=key):
                document = fixture()
                document["entries"][0][key] = value
                document = seal(document)
                observed = module.inspect_contract_registry(encode(document))
                self.assertIn("INVALID_REGISTRY_ENTRY", observed["diagnostics"])
                self.assertNotIn(CANARY, json.dumps(observed))

    def test_malformed_json_and_duplicate_keys_are_rejected(self):
        for raw in (b"{", b'{"contract":"a","contract":"b"}',
                    b'{"contract":NaN}', b'{"contract":"\xff"}'):
            with self.subTest(raw=raw[:20]):
                observed = module.inspect_contract_registry(raw)
                self.assertEqual(observed["state"], "INVALID_UNVERIFIED")
                self.assertIn("PARSE_ERROR", observed["diagnostics"])

    def test_missing_registry_fields_rejected(self):
        document = fixture()
        document.pop("entries")
        document = seal(document)
        observed = module.inspect_contract_registry(encode(document))
        self.assertIn("INVALID_REGISTRY_HEADER", observed["diagnostics"])

    def test_size_limit_and_wrong_type_do_not_elevate_authority(self):
        for raw in (b"x" * (module.MAX_REGISTRY_BYTES + 1), "{}", None):
            with self.subTest(isbytes=isinstance(raw, bytes)):
                observed = module.inspect_contract_registry(raw)
                self.assertEqual(observed["state"], "INVALID_UNVERIFIED")
                self.assertIn("SIZE_LIMIT", observed["diagnostics"])

    def test_only_exact_historical_runtime_result_alias_is_permitted(self):
        entry = fixture()["entries"][0]
        entry["schema_path"] = "schemas/agent_response_schema.json"
        entry["schema_id"] = "https://synapsys.local/schemas/runtime_result.v1.json"
        self.assertTrue(module._valid_entry(entry))
        entry["schema_id"] = "https://synapsys.local/schemas/another.v1.json"
        self.assertFalse(module._valid_entry(entry))

    def test_oversize_bytes_are_not_hashed(self):
        raw = b"x" * (module.MAX_REGISTRY_BYTES + 1)
        observed = module.inspect_contract_registry(raw)
        self.assertIsNone(observed["source_bytes_sha256"])
        self.assertIn("SIZE_LIMIT", observed["diagnostics"])

    def test_unknown_contract_can_exist_but_never_becomes_tracked(self):
        document = fixture()
        path = "schemas/other_v1_schema.json"
        document["entries"].append({
            "budget_profile": "CONTRACT_STANDARD_V1", "consumers": [],
            "declared_contracts": ["unknown_provider.v1"], "owner": "integration.hyperia",
            "schema_id": "https://synapsys.local/" + path,
            "schema_limits": {}, "schema_path": path,
            "schema_sha256": "f" * 64, "status": "ACTIVE", "supersedes": [],
        })
        document = seal(document)
        observed = module.inspect_contract_registry(encode(document))
        self.assertEqual(observed["state"], "DRIFT_UNVERIFIED")
        self.assertNotIn("unknown_provider.v1", observed["tracked_schemas"])
        self.assertEqual(observed["entries_count"], len(module.TRACKED_SCHEMAS) + 1)

if __name__ == "__main__":
    unittest.main()
