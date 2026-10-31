"""Synthetic assertions for later native verification; no executed evidence."""

from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
import socket
import sqlite3
import subprocess
import time
import unittest
from unittest import mock

from synapsys_lab import factory_checks
from synapsys_lab.bounded_json import strict_object


SOURCE_ID = "12345678-1234-5678-9abc-123456789abc"
RESULT = "factory-gates-result.json"
FAILURE = "factory-gates-failure.json"
LABELS = (
    "doctor", "source_policy", "contract_registry", "dependency_lock", "sbom",
    "test_authority", "collection", "regression", "api_smoke", "security", "package",
)
BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)
CANARY = "SYNTHETIC_CONFIDENTIAL_CANARY_7Q9"
CODES = {
    "INVALID_SOURCE_ID", "UNSUPPORTED", "INVALID_RAW_TYPE", "SIZE_LIMIT",
    "PARSE_ERROR", "JSON_DEPTH_LIMIT", "INVALID_STATUS", "INVALID_IDENTITY",
    "DIRTY_WORKTREE", "IDENTITY_DRIFT", "INVALID_RUNTIME_UNCHANGED",
    "RUNTIME_CHANGED", "INVALID_HASH", "INVALID_SCOPE", "INVALID_FAILURE_FIELDS",
    "INVALID_TIMESTAMP", "INVALID_RECORDS", "INVALID_RECORD", "UNKNOWN_CONTROL",
    "DUPLICATE_CONTROL", "INVALID_ARGV", "INVALID_EXIT_CODE", "CHRONOLOGY_ERROR",
    "MISSING_CONTROLS", "NONZERO_EXIT", "INTERRUPTED",
}


def digest(value):
    return hashlib.sha256(value).hexdigest()


def stamp(seconds):
    return (BASE + timedelta(seconds=seconds)).isoformat()


def identity():
    return {
        "commit": hashlib.sha1(b"synthetic commit", usedforsecurity=False).hexdigest(),
        "tree": hashlib.sha1(b"synthetic tree", usedforsecurity=False).hexdigest(),
        "worktree_status": "",
    }


def log_bytes(label):
    return ("synthetic completed log: " + label).encode("utf-8")


def record(label, index=0, exit_code=0):
    return {
        "label": label,
        "argv": ["synthetic-command", label],
        "started_at": stamp(index * 2),
        "finished_at": stamp(index * 2 + 1),
        "exit_code": exit_code,
        "log_sha256": digest(log_bytes(label)),
    }


def result_report():
    return {
        "status": "PASS", "before": identity(), "after": identity(),
        "records": [record(label, index) for index, label in enumerate(LABELS)],
        "verifier_sha256": digest(b"synthetic verifier"),
        "environment_inventory_sha256": digest(b"synthetic environment"),
        "runtime_unchanged": True, "finished_at": stamp(60),
        "scope": "synthetic intended scope",
    }


def failure_report(count=0):
    return {
        "status": "FAIL_OR_INTERRUPTED", "type": "SyntheticInterruption",
        "message": "synthetic interrupted operation", "source": identity(),
        "records": [record(label, index) for index, label in enumerate(LABELS[:count])],
        "at": stamp(60),
    }


def encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def replace_field(document, path, value, *, remove=False):
    target = document
    for part in path[:-1]:
        target = target[part]
    if remove:
        del target[path[-1]]
    else:
        target[path[-1]] = value


class FactoryChecksTests(unittest.TestCase):
    def project(self, raw, filename=RESULT, source_id=SOURCE_ID):
        output = factory_checks.parse_factory_report(filename, raw, source_id=source_id)
        self.assertEqual(set(output), {
            "source_id", "format", "profile_id", "report_sha256", "declared_status",
            "identities", "report_time", "controls", "diagnostics",
            "structurally_complete", "evidence_status",
        })
        self.assertEqual(output["evidence_status"], "UNVERIFIED")
        self.assertEqual(output["profile_id"], "factory-checks/1")
        self.assertIs(type(output["structurally_complete"]), bool)
        self.assertEqual(output["diagnostics"], sorted(set(output["diagnostics"])))
        self.assertLessEqual(len(output["diagnostics"]), 26)
        self.assertLessEqual(set(output["diagnostics"]), CODES)
        for facts in output["identities"].values():
            self.assertEqual(set(facts), {"commit", "tree", "clean_worktree"})
        for item in output["controls"]:
            self.assertEqual(set(item), {
                "label", "started_at", "finished_at", "exit_code", "observed_outcome",
                "expected_log_sha256", "evidence_status",
            })
            self.assertIn(item["label"], LABELS)
            self.assertIs(type(item["exit_code"]), int)
            self.assertEqual(item["evidence_status"], "UNVERIFIED")
            self.assertEqual(item["observed_outcome"],
                             "ZERO_EXIT" if item["exit_code"] == 0 else "NONZERO_EXIT")
        serialized = json.dumps(output, allow_nan=False, sort_keys=True)
        self.assertNotIn(CANARY, serialized)
        self.assertEqual(json.loads(serialized), output)
        return output

    def parse(self, document, filename=RESULT, source_id=SOURCE_ID):
        before = deepcopy(document)
        output = self.project(encode(document), filename, source_id)
        self.assertEqual(document, before)
        return output

    def test_complete_clean_result_has_only_unverified_declared_facts(self):
        document = result_report()
        raw = encode(document)
        with mock.patch.object(factory_checks, "strict_object", wraps=strict_object) as decoder:
            output = self.project(raw)
        decoder.assert_called_once_with(raw, maximum=1048576)
        self.assertTrue(output["structurally_complete"])
        self.assertEqual(output["diagnostics"], [])
        self.assertEqual(output["source_id"], SOURCE_ID)
        self.assertEqual(output["format"], "historical-result")
        self.assertEqual(output["declared_status"], "PASS")
        self.assertEqual(output["report_sha256"], digest(raw))
        facts = {"commit": identity()["commit"], "tree": identity()["tree"],
                 "clean_worktree": True}
        self.assertEqual(output["identities"], {"before": facts, "after": facts})
        self.assertEqual(output["report_time"], "2026-01-01T00:01:00.000000Z")
        self.assertEqual([item["label"] for item in output["controls"]], list(LABELS))
        for index, item in enumerate(output["controls"]):
            self.assertEqual(item["exit_code"], 0)
            self.assertEqual(item["expected_log_sha256"], digest(log_bytes(LABELS[index])))
            expected = (BASE + timedelta(seconds=2 * index)).isoformat(timespec="microseconds")
            self.assertEqual(item["started_at"], expected.replace("+00:00", "Z"))

    def test_empty_partial_and_full_interrupted_reports_never_grant_completeness(self):
        for count in (0, 1, 5, 11):
            with self.subTest(count=count):
                output = self.parse(failure_report(count), FAILURE)
                self.assertFalse(output["structurally_complete"])
                self.assertEqual(output["format"], "historical-failure")
                self.assertEqual(output["declared_status"], "FAIL_OR_INTERRUPTED")
                self.assertEqual(output["diagnostics"], ["INTERRUPTED"])
                self.assertEqual([item["label"] for item in output["controls"]], list(LABELS[:count]))
                self.assertEqual(set(output["identities"]), {"source"})
                self.assertEqual(output["report_time"], "2026-01-01T00:01:00.000000Z")

    def test_nonzero_completed_exits_remain_visible_in_both_formats(self):
        for filename, document in ((RESULT, result_report()), (FAILURE, failure_report(3))):
            for exit_code in (1, 7, -9):
                with self.subTest(filename=filename, exit_code=exit_code):
                    document["records"][1]["exit_code"] = exit_code
                    output = self.parse(document, filename)
                    self.assertFalse(output["structurally_complete"])
                    self.assertIn("NONZERO_EXIT", output["diagnostics"])
                    self.assertEqual(output["controls"][1]["exit_code"], exit_code)
                    self.assertEqual(output["controls"][1]["label"], "source_policy")

    def test_duplicate_nonzero_observation_is_not_hidden(self):
        for filename, document in ((RESULT, result_report()), (FAILURE, failure_report(2))):
            document["records"].append(record("doctor", 12, 8))
            output = self.parse(document, filename)
            self.assertFalse(output["structurally_complete"])
            self.assertIn("DUPLICATE_CONTROL", output["diagnostics"])
            doctors = [item for item in output["controls"] if item["label"] == "doctor"]
            self.assertEqual([item["exit_code"] for item in doctors], [0, 8])

    def test_missing_unknown_and_malformed_controls_preserve_other_observations(self):
        document = result_report()
        document["records"].pop(4)
        output = self.parse(document)
        self.assertIn("MISSING_CONTROLS", output["diagnostics"])
        self.assertEqual(len(output["controls"]), 10)
        for bad in (None, [], 3, CANARY, {"label": CANARY}, {"label": []}):
            with self.subTest(bad=bad):
                document = failure_report(3)
                document["records"].insert(1, bad)
                output = self.parse(document, FAILURE)
                self.assertEqual([item["label"] for item in output["controls"]], list(LABELS[:3]))
                self.assertTrue(set(output["diagnostics"]) & {"INVALID_RECORD", "UNKNOWN_CONTROL"})
                self.assertNotIn("MISSING_CONTROLS", output["diagnostics"])
        document = result_report()
        document["records"][5]["label"] = CANARY
        output = self.parse(document)
        self.assertIn("UNKNOWN_CONTROL", output["diagnostics"])
        self.assertFalse(output["structurally_complete"])

    def test_dirty_drift_and_runtime_changes_preserve_distinct_revision_facts(self):
        for side in ("before", "after"):
            for text in (" M /synthetic/" + CANARY, " ", "\n"):
                document = result_report()
                document[side]["worktree_status"] = text
                output = self.parse(document)
                self.assertFalse(output["structurally_complete"])
                self.assertFalse(output["identities"][side]["clean_worktree"])
                self.assertEqual(output["identities"][side]["commit"], identity()["commit"])
                self.assertIn("DIRTY_WORKTREE", output["diagnostics"])
        for field in ("commit", "tree"):
            document = result_report()
            changed = hashlib.sha1(field.encode(), usedforsecurity=False).hexdigest()
            document["after"][field] = changed
            output = self.parse(document)
            self.assertIn("IDENTITY_DRIFT", output["diagnostics"])
            self.assertEqual(output["identities"]["after"][field], changed)
            self.assertEqual(output["identities"]["before"][field], identity()[field])
        document = result_report()
        document["after"]["extra"] = CANARY
        self.assertIn("IDENTITY_DRIFT", self.parse(document)["diagnostics"])
        for value, code in ((False, "RUNTIME_CHANGED"), (1, "INVALID_RUNTIME_UNCHANGED"),
                            (None, "INVALID_RUNTIME_UNCHANGED"), ("true", "INVALID_RUNTIME_UNCHANGED")):
            document = result_report()
            document["runtime_unchanged"] = value
            output = self.parse(document)
            self.assertFalse(output["structurally_complete"])
            self.assertIn(code, output["diagnostics"])
        document = failure_report()
        document["source"]["worktree_status"] = CANARY
        output = self.parse(document, FAILURE)
        self.assertFalse(output["identities"]["source"]["clean_worktree"])

    def test_each_required_field_is_required_in_both_formats(self):
        for filename, fixture, identity_fields in (
                (RESULT, result_report, ("before", "after")),
                (FAILURE, lambda: failure_report(1), ("source",))):
            original = fixture()
            paths = [(key,) for key in original]
            paths += [(side, key) for side in identity_fields for key in identity()]
            paths += [("records", 0, key) for key in original["records"][0]]
            for path in paths:
                with self.subTest(filename=filename, path=path):
                    document = fixture()
                    replace_field(document, path, None, remove=True)
                    output = self.parse(document, filename)
                    self.assertFalse(output["structurally_complete"])
                    self.assertTrue(set(output["diagnostics"]) - {"INTERRUPTED"})

    def test_top_level_types_and_status_are_strict(self):
        for field, values in {
                "before": (None, [], "identity"), "after": (False, 7),
                "records": (None, {}, "records"), "scope": (None, [], 4, "", " \n"),
                "status": (None, [], {}, True, CANARY, "FAIL_OR_INTERRUPTED"),
        }.items():
            for value in values:
                document = result_report()
                document[field] = value
                output = self.parse(document)
                self.assertFalse(output["structurally_complete"])
                self.assertTrue(output["diagnostics"])
        for field in ("type", "message", "source", "records", "at"):
            document = failure_report(1)
            document[field] = None
            self.assertTrue(set(self.parse(document, FAILURE)["diagnostics"]) - {"INTERRUPTED"})
        document = failure_report()
        document["status"] = "PASS"
        self.assertIn("INVALID_STATUS", self.parse(document, FAILURE)["diagnostics"])

    def test_hash_and_identity_validation_does_not_discard_other_facts(self):
        hash_paths = [("verifier_sha256",), ("environment_inventory_sha256",),
                      ("records", 0, "log_sha256")]
        for path in hash_paths:
            for value in (None, 64, True, [], {}, "a" * 63, "a" * 65, "A" * 64, "g" * 64, CANARY):
                document = result_report()
                replace_field(document, path, value)
                output = self.parse(document)
                self.assertFalse(output["structurally_complete"])
                self.assertIn("INVALID_HASH", output["diagnostics"])
        for side in ("before", "after"):
            for field in ("commit", "tree"):
                for value in (None, [], True, "a" * 39, "a" * 41, "A" * 40, "z" * 40):
                    document = result_report()
                    document[side][field] = value
                    output = self.parse(document)
                    self.assertIn("INVALID_IDENTITY", output["diagnostics"])
                    self.assertIsNone(output["identities"][side][field])
                    self.assertEqual(len(output["controls"]), 11)
        document = result_report()
        document["before"]["worktree_status"] = False
        output = self.parse(document)
        self.assertIsNone(output["identities"]["before"]["clean_worktree"])
        self.assertIn("INVALID_IDENTITY", output["diagnostics"])

    def test_record_types_reject_boolean_integer_and_nonstring_argv(self):
        for field, values, code in (
                ("exit_code", (True, False, 0.0, "0", None, [], {}), "INVALID_EXIT_CODE"),
                ("argv", (None, "command", {}, [1], [False], [{}]), "INVALID_ARGV")):
            for value in values:
                document = failure_report(3)
                document["records"][1][field] = value
                output = self.parse(document, FAILURE)
                self.assertIn(code, output["diagnostics"])
                self.assertEqual([item["label"] for item in output["controls"]], [LABELS[0], LABELS[2]])
        document = result_report()
        document["records"][0]["argv"] = []
        self.assertTrue(self.parse(document)["structurally_complete"])

    def test_timestamps_reject_malformed_naive_and_overflowing_values(self):
        invalid = (None, 0, True, [], {}, CANARY, "2026-01-01",
                   "2026-01-01T00:00:00", "2026-02-30T00:00:00Z",
                   "2026-01-01T24:00:00Z", "2026-01-01T00:00:60Z",
                   "2026-01-01T00:00:00+24:00", "2026-01-01T00:00:00+00:99",
                   "0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00",
                   "2026-01-01X00:00:00Z", "2026-01-01T00:00:00.1234567Z")
        for path in (("finished_at",), ("records", 0, "started_at"),
                     ("records", 0, "finished_at")):
            for value in invalid:
                document = result_report()
                replace_field(document, path, value)
                output = self.parse(document)
                self.assertIn("INVALID_TIMESTAMP", output["diagnostics"])
                self.assertFalse(output["structurally_complete"])
        document = failure_report(2)
        document["at"] = CANARY
        output = self.parse(document, FAILURE)
        self.assertIsNone(output["report_time"])
        self.assertEqual(len(output["controls"]), 2)

    def test_offsets_fractional_seconds_and_equal_boundaries_normalize(self):
        document = result_report()
        document["finished_at"] = "2026-01-01T02:01:00+02:00"
        document["records"][0]["started_at"] = "2025-12-31T19:00:00-05:00"
        document["records"][0]["finished_at"] = "2026-01-01T00:00:00.125Z"
        output = self.parse(document)
        self.assertTrue(output["structurally_complete"])
        self.assertEqual(output["controls"][0]["finished_at"], "2026-01-01T00:00:00.125000Z")
        document = result_report()
        for item in document["records"]:
            item["started_at"] = item["finished_at"] = document["finished_at"]
        self.assertTrue(self.parse(document)["structurally_complete"])

    def test_inverted_late_and_cross_record_chronology_are_visible(self):
        for changes in ({"started_at": stamp(4), "finished_at": stamp(3)},
                        {"finished_at": stamp(61)}):
            document = failure_report(3)
            document["records"][1].update(changes)
            output = self.parse(document, FAILURE)
            self.assertIn("CHRONOLOGY_ERROR", output["diagnostics"])
            self.assertNotIn(LABELS[1], [item["label"] for item in output["controls"]])
            self.assertIn(LABELS[2], [item["label"] for item in output["controls"]])
        document = result_report()
        document["records"][1]["started_at"] = stamp(0)
        document["records"][1]["exit_code"] = 9
        output = self.parse(document)
        self.assertFalse(output["structurally_complete"])
        self.assertIn("CHRONOLOGY_ERROR", output["diagnostics"])
        self.assertEqual(output["controls"][1]["exit_code"], 9)
        document = result_report()
        document["records"].reverse()
        self.assertIn("CHRONOLOGY_ERROR", self.parse(document)["diagnostics"])

    def test_strict_json_rejects_corruption_duplicates_nonfinite_and_utf8(self):
        malformed = (
            b"", b"{", b"[]", b"null", b"true", b"{}{}", b'{"x":1,}', b"\xff",
            b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}', b'{"x":1e999}',
            b'{"status":"PASS","status":"PASS"}',
            b'{"before":{"commit":1,"commit":2}}',
            b'{"x":"\\ud800"}', b'{"\\udfff":1}', b'\xef\xbb\xbf{}',
            b'{"x":' + b"9" * 10000 + b"}",
        )
        for raw in malformed:
            with self.subTest(raw=raw[:80]):
                output = self.project(raw)
                self.assertEqual(output["diagnostics"], ["PARSE_ERROR"])
                self.assertEqual(output["report_sha256"], digest(raw))
                self.assertEqual(output["controls"], [])
                self.assertFalse(output["structurally_complete"])

    def test_exact_size_and_depth_limits_use_the_existing_boundary(self):
        raw = encode(result_report())
        exact = raw + b" " * (1048576 - len(raw))
        output = self.project(exact)
        self.assertTrue(output["structurally_complete"])
        self.assertEqual(output["report_sha256"], digest(exact))
        output = self.project(exact + b" ")
        self.assertEqual(output["diagnostics"], ["SIZE_LIMIT"])
        self.assertIsNone(output["report_sha256"])
        for nested_count in (19, 20):
            document = result_report()
            nested = 0
            for _ in range(nested_count):
                nested = {"x": nested}
            document["extra"] = nested
            output = self.parse(document)
            self.assertEqual(output["structurally_complete"], nested_count == 19)
            if nested_count == 20:
                self.assertEqual(output["diagnostics"], ["JSON_DEPTH_LIMIT"])
        document = result_report()
        document["extra"] = "[{" * 100
        self.assertTrue(self.parse(document)["structurally_complete"])

    def test_only_literal_names_and_absent_contracts_are_supported(self):
        for filename in (None, [], {}, b"factory-gates-result.json", "", "other.json",
                         "./" + RESULT, "../" + RESULT, "/" + RESULT,
                         "folder/" + RESULT, "folder\\" + RESULT,
                         RESULT + "\n", RESULT + "?x=1", RESULT.upper(), CANARY):
            output = self.project(encode(result_report()), filename)
            self.assertEqual(output["diagnostics"], ["UNSUPPORTED"])
            self.assertIsNone(output["format"])
            self.assertIsNone(output["declared_status"])
            self.assertEqual(output["controls"], [])
        for filename, fixture in ((RESULT, result_report), (FAILURE, failure_report)):
            for contract in (None, CANARY, "factory-checks/1", 1, {}, []):
                document = fixture()
                document["contract"] = contract
                output = self.parse(document, filename)
                self.assertEqual(output["diagnostics"], ["UNSUPPORTED"])
                self.assertEqual(output["identities"], {})
                self.assertFalse(output["structurally_complete"])

    def test_source_id_and_raw_types_are_validated_without_coercion(self):
        for value in (None, 1, True, [], {}, CANARY, SOURCE_ID.upper(),
                      SOURCE_ID.replace("-", ""), "{" + SOURCE_ID + "}",
                      "urn:uuid:" + SOURCE_ID, SOURCE_ID + " "):
            output = self.parse(result_report(), source_id=value)
            self.assertIn("INVALID_SOURCE_ID", output["diagnostics"])
            self.assertIsNone(output["source_id"])
            self.assertFalse(output["structurally_complete"])
        for raw in (None, "{}", [], {}, bytearray(b"{}"), memoryview(b"{}")):
            output = self.project(raw)
            self.assertEqual(output["diagnostics"], ["INVALID_RAW_TYPE"])
            self.assertIsNone(output["report_sha256"])
        mutable = bytearray(encode(result_report()))
        before = mutable[:]
        self.project(mutable)
        self.assertEqual(mutable, before)

    def test_confidentiality_allowlist_and_diagnostics_are_bounded(self):
        for filename, document in ((RESULT, result_report()), (FAILURE, failure_report(3))):
            document.update(scope=CANARY, type=CANARY, message=CANARY,
                            python=CANARY, platform=CANARY, extra={CANARY: CANARY},
                            producer_identity=CANARY, health="PASS", beta_accepted=True,
                            profile_id=CANARY, collected_count=999999)
            for item in document["records"]:
                item["argv"] = [CANARY, "/synthetic/" + CANARY, "$(" + CANARY + ")"]
                item["extra"] = {CANARY: CANARY}
            output = self.parse(document, filename)
            self.assertEqual(output["structurally_complete"], filename == RESULT)
            self.assertNotIn("999999", json.dumps(output))
            self.assertNotIn("/synthetic/", json.dumps(output))
        document = failure_report(2)
        document["records"] += [{"label": CANARY, "argv": CANARY, "exit_code": True,
                                  "started_at": CANARY, "finished_at": CANARY,
                                  "log_sha256": CANARY}] * 1000
        output = self.parse(document, FAILURE)
        self.assertEqual(len(output["controls"]), 2)
        self.assertLess(len(json.dumps(output)), 3000)
        self.project(("{\"" + CANARY).encode())

    def test_determinism_exact_byte_digest_and_fresh_output(self):
        document = result_report()
        raw = encode(document)
        original = raw[:]
        first = self.project(raw)
        for _ in range(4):
            self.assertEqual(self.project(raw), first)
        self.assertEqual(raw, original)
        whitespace = self.project(raw + b"\n")
        self.assertNotEqual(whitespace["report_sha256"], first["report_sha256"])
        whitespace["report_sha256"] = first["report_sha256"]
        self.assertEqual(whitespace, first)
        first["controls"][0]["exit_code"] = 18
        first["diagnostics"].append("LOCAL_TEST_MUTATION")
        self.assertEqual(self.project(raw)["controls"][0]["exit_code"], 0)
        self.assertEqual(self.project(raw)["diagnostics"], [])

    def test_invocation_requires_no_io_process_store_or_clock(self):
        inputs = ((RESULT, encode(result_report())), (FAILURE, encode(failure_report(2))))
        forbidden = AssertionError("unexpected authority used")
        with ExitStack() as stack:
            for target in ("builtins.open", "io.open", "os.open", "os.scandir",
                           "socket.socket", "socket.getaddrinfo", "subprocess.Popen",
                           "sqlite3.connect", "time.time", "time.monotonic"):
                stack.enter_context(mock.patch(target, side_effect=forbidden))
            for filename, raw in inputs:
                self.project(raw, filename)
        # Imported stdlib targets are explicit, so patches never import a service.
        self.assertIsNotNone(io.open)
        self.assertIsNotNone(os.open)
        self.assertIsNotNone(socket.socket)
        self.assertIsNotNone(subprocess.Popen)
        self.assertIsNotNone(sqlite3.connect)
        self.assertIsNotNone(time.time)
