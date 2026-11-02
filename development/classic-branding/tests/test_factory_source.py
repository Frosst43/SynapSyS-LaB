"""Focused synthetic source-profile assertions for later trusted verification.

Uses real local authentication, explicit Observer bootstrap and temporary roots.
No test result, installation or resource qualification is asserted here.
"""

import base64
from contextlib import ExitStack
from dataclasses import fields
from datetime import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
from uuid import UUID

from synapsys_lab import factory_checks
from synapsys_lab import safe_ingestion as ingestion
from synapsys_lab.local_auth import AuthenticationError, LocalSecurity, read_access_code
from synapsys_lab.observer_state import ObserverStateStore
from synapsys_lab.state import PrivateStateBoundaryError, PrivateStateStore


REPORTS = ("factory-gates-result.json", "factory-gates-failure.json")
LOGS = (
    "doctor.log", "source_policy.log", "contract_registry.log", "dependency_lock.log",
    "sbom.log", "test_authority.log", "collection.log", "regression.log",
    "api_smoke.log", "security.log", "package.log",
)
NAMES = REPORTS + LOGS
OLD_FAMILIES = (
    "synapsys", "engineer", "hyperia", "training", "validation",
    "external_audit", "observation_event",
)
CANARY = "SYNTHETIC_FACTORY_SOURCE_CANARY_84P"
PUBLIC_FIELDS = {
    "state", "source_id", "bytes_read", "entries_examined", "files_examined",
    "records_delivered", "pending", "diagnostics",
}
METADATA_FIELDS = {
    "source_id", "relative_path", "device", "inode", "file_length", "offset",
    "length", "sha256", "mtime_ns", "ctime_ns", "coherence", "format_hint",
    "diagnostics",
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def source_inventory(root):
    # Access times are deliberately excluded: read-only observation may change them.
    result = {}
    for path in root.rglob("*"):
        metadata = path.lstat()
        result[path.relative_to(root).as_posix()] = (
            metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_nlink,
            metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns,
            sha(path.read_bytes()) if stat.S_ISREG(metadata.st_mode) else None,
        )
    return result


def report_bytes():
    identity = {"commit": "a" * 40, "tree": "b" * 40, "worktree_status": ""}
    records = []
    for index, name in enumerate(LOGS):
        records.append({
            "label": name[:-4], "argv": ["$(" + CANARY + ")", "../outside.json"],
            "started_at": f"2026-01-01T00:00:{index * 2:02d}Z",
            "finished_at": f"2026-01-01T00:00:{index * 2 + 1:02d}Z",
            "exit_code": 0, "log_sha256": sha(CANARY.encode()),
            "log_path": "../outside.json",
        })
    return json.dumps({
        "status": "PASS", "before": identity, "after": identity,
        "runtime_unchanged": True, "finished_at": "2026-01-01T00:01:00Z",
        "scope": CANARY, "verifier_sha256": "c" * 64,
        "environment_inventory_sha256": "d" * 64, "records": records,
        "reference": "../outside.json", "command": "$(" + CANARY + ")",
        "health": "PASS", "beta_accepted": True,
    }, separators=(",", ":")).encode()


class FactorySourceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="factory-source-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.private = self.base / "private"
        self.source = self.base / "source"
        self.source.mkdir()
        self.foundation = PrivateStateStore(self.private / "private-state.sqlite3")
        self.foundation.initialize()
        self.foundation_before = self.foundation.snapshot()
        self.store = ObserverStateStore(self.private)
        plan = self.store.preflight()
        self.assertEqual(plan["outcome"], "ready")
        initialized = self.store.initialize(authorized=True, plan_identity=plan["plan_identity"])
        self.assertEqual(initialized["outcome"], "initialized")
        self.auth_now = [1000.0]
        self.security = LocalSecurity(self.private, clock=lambda: self.auth_now[0])
        self.security.start()
        self.addCleanup(self.security.close)
        self.login()
        self.service = ingestion.SafeIngestion(self.store, self.security)
        self.addCleanup(self.service.close)
        self.now = [100.0]
        self.budget = ingestion.ReadBudget(clock=lambda: self.now[0])
        patcher = mock.patch.object(ingestion, "_PROCESS_BUDGET", self.budget)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.received = []
        self.registration = self.register(self.source)
        self.source_id = self.registration["source_id"]

    def login(self):
        challenge, csrf = self.security.challenge()
        self.session = self.security.login(read_access_code(self.private), challenge, csrf)

    def register(self, root, family="factory_checks"):
        return self.service.register(
            self.session.token, self.session.csrf_token, path=str(root),
            alias="Synthetic factory", family=family,
        )

    def write(self, relative, raw, root=None):
        path = (self.source if root is None else root) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return path

    def consume(self, transaction, records):
        self.assertIsInstance(records, tuple)
        self.received.extend(records)

    def cycle(self, source_id=None, consumer=None, service=None):
        result = (self.service if service is None else service).cycle(
            self.session.token, self.session.csrf_token, source_id or self.source_id,
            consume=self.consume if consumer is None else consumer,
        )
        self.assertEqual(set(result), PUBLIC_FIELDS)
        self.assertIn(result["state"], {"OBSERVED", "UNKNOWN", "PAUSED"})
        self.assertLessEqual(result["bytes_read"], 4194304)
        self.assertLessEqual(result["entries_examined"], 256)
        self.assertLessEqual(result["files_examined"], 128)
        self.assertLessEqual(result["records_delivered"], 100)
        json.dumps(result, allow_nan=False)
        return result

    def advance(self, seconds=5):
        self.now[0] += seconds

    @staticmethod
    def codes(result):
        return {item["code"] for item in result["diagnostics"]}

    def cursor(self, relative, source_id=None):
        key = ingestion._digest([source_id or self.source_id, relative])
        return self.store.get("cursor", key)

    def reopen(self):
        self.service.close()
        self.store = ObserverStateStore(self.private)
        self.service = ingestion.SafeIngestion(self.store, self.security)
        self.addCleanup(self.service.close)

    def assert_whole(self, record, raw, path, source_id=None):
        metadata = path.stat()
        self.assertIsInstance(record, ingestion.SourceBytes)
        self.assertIs(type(record.content), bytes)
        self.assertEqual(record.content, raw)
        self.assertEqual(record.source_id, source_id or self.source_id)
        self.assertEqual(record.source_alias, "Synthetic factory")
        self.assertEqual(record.source_family, "factory_checks")
        self.assertEqual(record.offset, 0)
        self.assertEqual(record.length, len(raw))
        self.assertEqual(record.file_length, len(raw))
        self.assertEqual(record.sha256, sha(raw))
        self.assertEqual((record.device, record.inode), (metadata.st_dev, metadata.st_ino))
        self.assertEqual((record.mtime_ns, record.ctime_ns),
                         (metadata.st_mtime_ns, metadata.st_ctime_ns))
        self.assertEqual(record.coherence, "COHERENT")
        self.assertEqual(record.diagnostics, ())
        self.assertEqual(record.format_hint, "factory_report_bytes" if path.name in REPORTS
                         else "factory_log_bytes")
        self.assertIsNotNone(datetime.fromisoformat(record.observed_at).utcoffset())
        self.assertEqual(set(record.metadata()), METADATA_FIELDS)
        self.assertFalse(hasattr(record, "open"))

    def test_all_thirteen_names_at_root_and_in_valid_directories_are_opaque(self):
        expected = {}
        for prefix in ("", "run-1/checks.v1/"):
            for index, name in enumerate(NAMES):
                relative = prefix + name
                raw = (b'{malformed report\xff\n' if name in REPORTS else
                       bytes([index, 255, 0]) + b'\n{}\n' + CANARY.encode())
                expected[relative] = raw
                self.write(relative, raw)
        before = source_inventory(self.source)
        with mock.patch.object(ingestion, "strict_object",
                               side_effect=AssertionError("opaque bytes decoded")) as decoder:
            result = self.cycle()
        decoder.assert_not_called()
        self.assertEqual(result["records_delivered"], 26)
        self.assertEqual(result["bytes_read"], sum(map(len, expected.values())))
        self.assertFalse(result["pending"])
        self.assertNotIn("PARSE_ERROR", self.codes(result))
        actual = {record.relative_path: record for record in self.received}
        self.assertEqual(set(actual), set(expected))
        for relative, raw in expected.items():
            self.assert_whole(actual[relative], raw, self.source / relative)
        self.assertEqual(source_inventory(self.source), before)
        self.assertEqual(self.foundation.snapshot(), self.foundation_before)
        self.assertEqual([field.name for field in fields(ingestion.SourceBytes)], [
            "source_id", "source_alias", "source_family", "relative_path", "device",
            "inode", "file_length", "offset", "content", "sha256", "observed_at",
            "mtime_ns", "ctime_ns", "coherence", "format_hint", "diagnostics",
        ])

    def test_closed_policy_rejects_unknown_and_decorated_names_without_reads(self):
        unknown = {
            "arbitrary.json", "arbitrary.jsonl", "evidence.txt", "stdout.txt", "stderr.txt",
            "security-receipt.json", "receipt.json", "report.xml", "security.xml",
            "factory-gates-result.jsonl", "factory-gates-failure.xml", "unknown.log",
            "trainer_state.json", "doctor.txt", "package.log.sha256", "sbom.json",
        }
        for name in NAMES:
            unknown.update({name.upper(), "x-" + name, name + ".bak", name + ".json",
                            name + ".jsonl", name + ".xml"})
        self.assertFalse(set(NAMES) & unknown)
        for name in sorted(unknown):
            with self.subTest(name=name):
                for prefix in ("", "run/"):
                    with self.assertRaises(ingestion.IngestionError) as caught:
                        ingestion._file_kind(ingestion.relative_parts(prefix + name), "factory_checks")
                    self.assertEqual(caught.exception.code, "FILE_NOT_ALLOWLISTED")
            self.write(name, b"{}")
        with mock.patch.object(os, "pread", side_effect=AssertionError("unlisted file read")):
            result = self.cycle()
        self.assertEqual(result["files_examined"], len(unknown))
        self.assertEqual(result["records_delivered"], 0)
        self.assertEqual(result["bytes_read"], 0)
        self.assertIn("FILE_NOT_ALLOWLISTED", self.codes(result))
        self.assertEqual(self.received, [])
        self.assertFalse(any(row["kind"] in {"cursor", "observation"}
                             for row in self.store.snapshot()["heads"]))
        for relative in ("../doctor.log", "/doctor.log", "./doctor.log", "run//doctor.log",
                         "run/../doctor.log", "run\\doctor.log", "doctor.log?x=1",
                         "doctor.log#x", "%64octor.log", ".hidden/doctor.log",
                         "credentials/doctor.log", "doctor.log\n", "a/" * 8 + "doctor.log"):
            with self.subTest(relative=relative), self.assertRaises(ingestion.IngestionError):
                ingestion.relative_parts(relative)

    def test_old_families_keep_generic_names_decoding_and_training_exception(self):
        corpus = {
            "ordinary.json": b'{"ok":true}', "trainer_state.json": b"{}",
            "events.jsonl": b'{}\n{"n":1}\r\n', "evidence.txt": b"evidence",
            "stdout.txt": b"stdout", "stderr.txt": b"stderr",
            REPORTS[0]: b'{"status":"PASS"}', REPORTS[1]: b"{broken",
            "invalid.json": b"\xff", "bad.jsonl": b"[]\n",
            "bad-text/evidence.txt": b"\xff", "unknown.xml": b"<root/>",
            "doctor.log": b"arbitrary bytes",
        }
        for family in OLD_FAMILIES:
            with self.subTest(family=family):
                root = self.base / family
                root.mkdir()
                for relative, raw in corpus.items():
                    self.write(relative, raw, root)
                source_id = self.register(root, family)["source_id"]
                begin = len(self.received)
                self.advance()
                result = self.cycle(source_id)
                batch = self.received[begin:]
                expected = {"trainer_state.json", "events.jsonl", "evidence.txt",
                            "stdout.txt", "stderr.txt"}
                if family != "training":
                    expected |= {"ordinary.json", REPORTS[0]}
                self.assertEqual({record.relative_path for record in batch}, expected)
                self.assertEqual(len(batch), len(expected) + 1)
                self.assertIn("PARSE_ERROR", self.codes(result))
                self.assertIn("FILE_NOT_ALLOWLISTED", self.codes(result))
                self.assertTrue(all(record.source_family == family for record in batch))
                for record in batch:
                    self.assertIn(record.format_hint, {"json", "jsonl", "evidence_text"})
                self.advance()
                repeated = self.cycle(source_id)
                self.assertEqual(repeated["records_delivered"], 0)
                self.assertEqual(repeated["bytes_read"], 0)

    def test_empty_malformed_deep_reports_and_non_utf8_long_logs_remain_whole(self):
        samples = (
            b"", b"{", b"[]", b'{"x":1,"x":2}', b'{"x":NaN}', b"\xff",
            b'{"x":"\\ud800"}', b'{"x":' * 25 + b"0" + b"}" * 25,
            b"{}\n{}\n", b"\x00\xff" * 40000,
        )
        expected = {}
        for index, raw in enumerate(samples):
            for name in (REPORTS[0], "doctor.log"):
                relative = f"case-{index}/" + name
                expected[relative] = raw
                self.write(relative, raw)
        result = self.cycle()
        self.assertEqual(result["records_delivered"], len(expected))
        self.assertFalse({"PARSE_ERROR", "JSON_DEPTH_LIMIT", "INCOMPLETE_LINE",
                          "LINE_SIZE_LIMIT"} & self.codes(result))
        for record in self.received:
            self.assert_whole(record, expected[record.relative_path], self.source / record.relative_path)
        self.advance()
        self.assertEqual(self.cycle()["bytes_read"], 0)
        self.assertEqual(len(self.received), len(expected))

    def test_report_source_record_feeds_unchanged_parser_without_authority(self):
        raw = report_bytes()
        self.write("run/" + REPORTS[0], raw)
        outside = self.base / "outside.json"
        outside.write_bytes(CANARY.encode())
        before = source_inventory(self.source)
        projected = []

        def consumer(transaction, records):
            self.assertEqual(len(records), 1)
            record = records[0]
            self.assert_whole(record, raw, self.source / record.relative_path)
            # The parser gets supplied bytes only, while all I/O capabilities are blocked.
            with ExitStack() as stack:
                for target in ("builtins.open", "io.open", "os.open", "os.scandir",
                               "sqlite3.connect", "socket.socket", "socket.getaddrinfo",
                               "subprocess.Popen", "os.system"):
                    stack.enter_context(mock.patch(target, side_effect=AssertionError("parser authority")))
                parsed = factory_checks.parse_factory_report(
                    Path(record.relative_path).name, record.content, source_id=record.source_id,
                )
                self.assertTrue(ingestion.evidence_matches(record, sha(raw)))
            projected.append(parsed)
            self.consume(transaction, records)

        real_open = os.open
        source_identity = ingestion._identity((self.source / "run" / REPORTS[0]).stat())
        source_opens = []

        def guarded_open(name, flags, *args, **kwargs):
            self.assertNotEqual(os.fsdecode(name), "outside.json")
            self.assertNotEqual(os.fsdecode(name), str(outside))
            descriptor = real_open(name, flags, *args, **kwargs)
            if ingestion._identity(os.fstat(descriptor)) == source_identity:
                source_opens.append(flags)
                self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
                self.assertTrue(flags & os.O_NOFOLLOW)
                self.assertFalse(flags & (os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            return descriptor

        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(os, "open", side_effect=guarded_open))
            for name in ("write", "rename", "replace", "unlink", "remove", "system"):
                stack.enter_context(mock.patch.object(os, name, side_effect=AssertionError("mutation or command")))
            stack.enter_context(mock.patch.object(subprocess, "Popen", side_effect=AssertionError("process")))
            stack.enter_context(mock.patch.object(socket.socket, "connect", side_effect=AssertionError("network")))
            result = self.cycle(consumer=consumer)
        self.assertTrue(source_opens)
        self.assertEqual(result["state"], "OBSERVED")
        parsed = projected[0]
        self.assertTrue(parsed["structurally_complete"])
        self.assertEqual(parsed["diagnostics"], [])
        self.assertEqual(parsed["evidence_status"], "UNVERIFIED")
        self.assertEqual(parsed["declared_status"], "PASS")
        self.assertEqual(parsed["source_id"], self.source_id)
        self.assertEqual(parsed["report_sha256"], sha(raw))
        self.assertEqual(len(parsed["controls"]), 11)
        self.assertTrue(all(item["evidence_status"] == "UNVERIFIED" for item in parsed["controls"]))
        self.assertFalse({"health", "beta_accepted", "command", "reference"} & set(parsed))
        self.assertNotIn(CANARY, json.dumps(parsed))
        self.assertEqual(source_inventory(self.source), before)
        self.assertEqual(outside.read_bytes(), CANARY.encode())
        self.assertEqual(self.foundation.snapshot(), self.foundation_before)
        # Ensure explicit patch targets were imported without adding runtime dependencies.
        self.assertIsNotNone(io.open)
        self.assertIsNotNone(sqlite3.connect)

    def test_metadata_only_storage_public_projection_and_source_preservation(self):
        raw = CANARY.encode() + b"\x00\xff\n"
        self.write("doctor.log", raw)
        before = source_inventory(self.source)
        result = self.cycle()
        record = self.received[0]
        snapshot = self.store.snapshot()
        self.assertEqual({row["kind"] for row in snapshot["heads"]},
                         {"source", "cursor", "observation"})
        observations = [json.loads(row["content_json"]) for row in snapshot["revisions"]
                        if row["kind"] == "observation"]
        self.assertEqual(observations, [record.metadata()])
        cursor = self.cursor("doctor.log")["document"]
        self.assertEqual(set(cursor), {"stamp", "offset", "awaiting_append",
                                      "anchor_length", "anchor_sha256"})
        self.assertEqual(cursor["offset"], len(raw))
        self.assertFalse(cursor["awaiting_append"])
        public = self.service.sources(self.session.token, self.session.csrf_token)
        serialized = json.dumps([result, public, snapshot], sort_keys=True)
        for marker in (CANARY, raw.hex(), base64.b64encode(raw).decode()):
            self.assertNotIn(marker, serialized)
            self.assertNotIn(marker.encode(), self.store.database_path.read_bytes())
        self.assertNotIn(str(self.source), json.dumps([result, public, self.store.audit_page()]))
        self.assertEqual(set(self.registration), {"source_id", "alias", "family", "policy_id",
                                                  "policy_version", "state"})
        self.assertEqual(self.registration["policy_id"], "observer-source-read")
        self.assertEqual(self.registration["policy_version"], "1")
        self.assertEqual(str(UUID(self.source_id)), self.source_id)
        document = self.store.get("source", self.source_id)["document"]
        self.assertEqual(document["identity"], list(ingestion._identity(self.source.stat())))
        self.assertEqual(source_inventory(self.source), before)
        self.assertTrue(self.store.verify_integrity())

    def test_repeats_reopening_and_security_restart_preserve_committed_cursors(self):
        for name in NAMES:
            self.write(name, name.encode())
        self.assertEqual(self.cycle()["records_delivered"], 13)
        durable = {name: self.cursor(name) for name in NAMES}
        revisions = self.store.snapshot()["revisions"]
        for reopen in (False, True, True):
            if reopen:
                self.reopen()
            self.advance()
            with mock.patch.object(os, "pread", side_effect=AssertionError("unchanged file read")):
                result = self.cycle()
            self.assertEqual(result["records_delivered"], 0)
            self.assertEqual(result["bytes_read"], 0)
            self.assertEqual({name: self.cursor(name) for name in NAMES}, durable)
            self.assertEqual(self.store.snapshot()["revisions"], revisions)
        old_session = self.session
        self.security.close()
        self.security.start()
        with mock.patch.object(ingestion, "SourceRoot") as opened:
            with self.assertRaises(AuthenticationError):
                self.service.cycle(old_session.token, old_session.csrf_token,
                                   self.source_id, consume=self.consume)
            opened.assert_not_called()
        self.login()
        self.reopen()
        self.advance()
        self.assertEqual(self.cycle()["records_delivered"], 0)
        self.assertEqual(len(self.received), 13)
        self.assertEqual({name: self.cursor(name) for name in NAMES}, durable)

    def test_whole_file_changes_restart_at_zero_instead_of_using_line_offsets(self):
        path = self.write("doctor.log", b"first\n")
        self.cycle()
        for raw in (b"first\nsecond\n", b"short", b"other"):
            old_mtime = path.stat().st_mtime_ns
            path.write_bytes(raw)
            os.utime(path, ns=(path.stat().st_atime_ns, old_mtime + 1000000000))
            self.advance()
            result = self.cycle()
            self.assertEqual(result["records_delivered"], 1)
            self.assertEqual(result["bytes_read"], len(raw))
            self.assert_whole(self.received[-1], raw, path)
            self.advance()
            self.assertEqual(self.cycle()["bytes_read"], 0)

    def test_authentication_and_csrf_fail_before_any_source_open(self):
        before = self.store.snapshot()
        for token, csrf in ((None, None), ("0" * 64, "0" * 64),
                            (self.session.token, None), (self.session.token, "0" * 64)):
            with self.subTest(token=token is not None, csrf=csrf is not None):
                with mock.patch.object(ingestion, "SourceRoot") as opened:
                    with mock.patch.object(os, "pread") as read:
                        with self.assertRaises(AuthenticationError):
                            self.service.register(token, csrf, path=str(self.source),
                                                  alias="Synthetic factory", family="factory_checks")
                        with self.assertRaises(AuthenticationError):
                            self.service.cycle(token, csrf, self.source_id, consume=self.consume)
                        opened.assert_not_called()
                        read.assert_not_called()
        self.auth_now[0] = self.session.expires_at
        with mock.patch.object(ingestion, "SourceRoot") as opened:
            with self.assertRaises(AuthenticationError):
                self.cycle()
            opened.assert_not_called()
        self.assertEqual(self.store.snapshot(), before)
        self.assertTrue(any(row["event_type"] == "authorization_rejected"
                            for row in self.security.audit_page()))

    def test_registration_requires_separate_explicit_observer_bootstrap(self):
        private = self.base / "uninitialized"
        foundation = PrivateStateStore(private / "private-state.sqlite3")
        foundation.initialize()
        before = foundation.snapshot()
        store = ObserverStateStore(private)
        security = LocalSecurity(private)
        security.start()
        self.addCleanup(security.close)
        challenge, csrf = security.challenge()
        session = security.login(read_access_code(private), challenge, csrf)
        service = ingestion.SafeIngestion(store, security)
        self.addCleanup(service.close)
        with mock.patch.object(ingestion, "SourceRoot") as opened:
            with self.assertRaises(PrivateStateBoundaryError):
                service.register(session.token, session.csrf_token, path=str(self.source),
                                 alias="Synthetic factory", family="factory_checks")
            opened.assert_not_called()
        self.assertFalse(store.database_path.exists())
        with self.assertRaises(PermissionError):
            store.initialize()
        plan = store.preflight()
        store.initialize(authorized=True, plan_identity=plan["plan_identity"])
        registered = service.register(session.token, session.csrf_token, path=str(self.source),
                                      alias="Synthetic factory", family="factory_checks")
        self.assertEqual(registered["family"], "factory_checks")
        self.assertEqual(foundation.snapshot(), before)

    def test_invalid_roots_and_replaced_registered_root_cannot_supply_bytes(self):
        linked = self.base / "linked"
        linked.symlink_to(self.source, target_is_directory=True)
        leaf = self.write("doctor.log", b"original")
        for root in ("/", "/proc", "/sys", "/dev", "/run", str(Path.home()),
                     str(self.private), str(self.private / "child"), str(self.base),
                     str(self.source) + "/../private", str(linked), str(leaf)):
            with self.subTest(root=root), self.assertRaises(ingestion.IngestionError):
                self.register(root)
        self.source.rename(self.base / "retired")
        self.source.mkdir()
        self.write("doctor.log", b"replacement")
        with mock.patch.object(os, "pread") as reads:
            result = self.cycle()
        reads.assert_not_called()
        self.assertIn("ROOT_IDENTITY_CHANGED", self.codes(result))
        self.assertEqual(self.received, [])
        other_id = self.register(self.source)["source_id"]
        self.assertNotEqual(other_id, self.source_id)
        self.advance()
        self.assertEqual(self.cycle(other_id)["records_delivered"], 1)
        self.assertEqual(self.received[0].content, b"replacement")

    def test_symlinks_hardlinks_fifo_socket_and_linked_directories_are_not_read(self):
        outside = self.base / "outside"
        outside.mkdir()
        target = outside / "doctor.log"
        target.write_bytes(CANARY.encode())
        (self.source / "doctor.log").symlink_to(target)
        os.link(target, self.source / "source_policy.log")
        os.mkfifo(self.source / "contract_registry.log")
        local_socket = socket.socket(socket.AF_UNIX)
        self.addCleanup(local_socket.close)
        local_socket.bind(str(self.source / "dependency_lock.log"))
        (self.source / "linked").symlink_to(outside, target_is_directory=True)
        (self.source / "sbom.log").symlink_to(outside / "absent")
        before = source_inventory(self.source)
        with mock.patch.object(os, "pread") as reads:
            result = self.cycle()
        reads.assert_not_called()
        self.assertIn("FILE_TYPE_REJECTED", self.codes(result))
        self.assertEqual(self.received, [])
        self.assertEqual(source_inventory(self.source), before)
        self.assertEqual(target.read_bytes(), CANARY.encode())

    def test_cross_device_metadata_is_rejected_before_read(self):
        self.write("doctor.log", b"synthetic")
        real_stat = os.stat

        def foreign_device(name, *args, **kwargs):
            metadata = real_stat(name, *args, **kwargs)
            if name == "doctor.log" and kwargs.get("dir_fd") is not None:
                values = {field: getattr(metadata, field) for field in (
                    "st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns",
                    "st_mode", "st_nlink",
                )}
                values["st_dev"] += 1
                return SimpleNamespace(**values)
            return metadata

        with mock.patch.object(os, "stat", side_effect=foreign_device):
            with mock.patch.object(os, "pread") as reads:
                result = self.cycle()
        reads.assert_not_called()
        self.assertIn("FILE_TYPE_REJECTED", self.codes(result))
        self.assertEqual(self.received, [])

    def test_stat_open_swaps_cannot_read_replacement_bytes(self):
        for replacement_kind in ("symlink", "regular"):
            with self.subTest(replacement_kind=replacement_kind):
                root = self.base / replacement_kind
                root.mkdir()
                path = self.write("doctor.log", b"inside", root)
                replacement = self.base / (replacement_kind + "-replacement")
                replacement.write_bytes(CANARY.encode())
                source_id = self.register(root)["source_id"]
                real_open = os.open
                swapped = []

                def swap(name, flags, *args, **kwargs):
                    if name == "doctor.log" and not swapped:
                        swapped.append(True)
                        path.unlink()
                        if replacement_kind == "symlink":
                            path.symlink_to(replacement)
                        else:
                            replacement.rename(path)
                    return real_open(name, flags, *args, **kwargs)

                self.advance()
                with mock.patch.object(os, "open", side_effect=swap):
                    with mock.patch.object(os, "pread") as reads:
                        result = self.cycle(source_id)
                reads.assert_not_called()
                self.assertEqual(swapped, [True])
                self.assertEqual(result["records_delivered"], 0)
                self.assertTrue({"SOURCE_ENTRY_UNAVAILABLE", "FILE_IDENTITY_CHANGED"}
                                & self.codes(result))
                self.assertIsNone(self.cursor("doctor.log", source_id))
        self.assertEqual(self.received, [])

    def test_incoherent_and_short_reads_debit_budget_without_committing_records(self):
        raw = b"x" * 70000
        path = self.write("doctor.log", raw)
        real_read = os.pread
        changed = []

        def change_after_last_read(fd, size, offset):
            chunk = real_read(fd, size, offset)
            if offset + size == len(raw) and not changed:
                changed.append(True)
                metadata = path.stat()
                os.utime(path, ns=(metadata.st_atime_ns, metadata.st_mtime_ns + 1000000000))
            return chunk

        with mock.patch.object(os, "pread", side_effect=change_after_last_read):
            result = self.cycle()
        self.assertEqual(changed, [True])
        self.assertEqual(result["bytes_read"], len(raw))
        self.assertIn("INCOHERENT_READ", self.codes(result))
        self.assertEqual(self.received, [])
        self.assertIsNone(self.cursor("doctor.log"))
        self.advance()
        with mock.patch.object(os, "pread", side_effect=lambda fd, size, offset:
                               real_read(fd, size, offset)[:-1]):
            short = self.cycle()
        self.assertIn("INCOHERENT_READ", self.codes(short))
        self.assertEqual(short["bytes_read"], 65535)
        self.assertIsNone(self.cursor("doctor.log"))
        self.assertEqual(self.received, [])
        self.advance()
        self.assertEqual(self.cycle()["records_delivered"], 1)
        self.assert_whole(self.received[0], raw, path)
        self.assertEqual(self.budget.minute_bytes, len(raw) * 2 + 65535)

    def test_exact_file_limit_and_oversize_rejection_before_file_open(self):
        exact = b"\xff" * 1048576
        self.write("doctor.log", exact)
        oversized = self.write(REPORTS[0], exact + b"x")
        real_open = os.open
        opened = []

        def guard(name, flags, *args, **kwargs):
            if name == oversized.name:
                raise AssertionError("oversize source file opened")
            if name == "doctor.log":
                opened.append(name)
            return real_open(name, flags, *args, **kwargs)

        with mock.patch.object(os, "open", side_effect=guard):
            result = self.cycle()
        self.assertEqual(opened, ["doctor.log"])
        self.assertEqual(result["bytes_read"], 1048576)
        self.assertEqual(result["records_delivered"], 1)
        self.assertIn("FILE_SIZE_LIMIT", self.codes(result))
        self.assertIsNone(self.cursor(REPORTS[0]))
        self.assert_whole(self.received[0], exact, self.source / "doctor.log")

    def test_cycle_budget_pauses_whole_files_and_resumes_live_and_after_restart(self):
        for restart in (False, True):
            with self.subTest(restart=restart):
                root = self.base / ("restart-budget" if restart else "live-budget")
                root.mkdir()
                expected = {}
                for index, name in enumerate(NAMES[:6]):
                    expected[name] = bytes([index]) * 900000
                    self.write(name, expected[name], root)
                source_id = self.register(root)["source_id"]
                begin = len(self.received)
                self.advance(60)
                first = self.cycle(source_id)
                self.assertEqual(first["records_delivered"], 4)
                self.assertEqual(first["bytes_read"], 3600000)
                self.assertTrue(first["pending"])
                self.assertIn("BYTE_BUDGET_PAUSE", self.codes(first))
                completed = {record.relative_path for record in self.received[begin:]}
                for name in set(expected) - completed:
                    self.assertIsNone(self.cursor(name, source_id))
                if restart:
                    self.reopen()
                self.advance()
                second = self.cycle(source_id)
                self.assertEqual(second["records_delivered"], 2)
                self.assertEqual(second["bytes_read"], 1800000)
                self.assertFalse(second["pending"])
                batch = self.received[begin:]
                self.assertEqual(len(batch), 6)
                self.assertEqual({record.relative_path for record in batch}, set(expected))
                for record in batch:
                    self.assert_whole(record, expected[record.relative_path],
                                      root / record.relative_path, source_id)
                self.reopen()
                self.advance()
                self.assertEqual(self.cycle(source_id)["bytes_read"], 0)

    def test_minute_budget_and_polling_are_shared_across_roots_and_instances(self):
        roots = []
        for index in range(5):
            root = self.base / f"minute-{index}"
            root.mkdir()
            for name in NAMES[:5]:
                self.write(name, b"x" * 1048576, root)
            roots.append(self.register(root)["source_id"])
        other = ingestion.SafeIngestion(self.store, self.security)
        self.addCleanup(other.close)
        total = 0
        for index, source_id in enumerate(roots[:4]):
            result = self.cycle(source_id, service=self.service if index % 2 else other)
            self.assertEqual(result["bytes_read"], 4194304)
            self.assertEqual(result["records_delivered"], 4)
            self.assertTrue(result["pending"])
            total += result["bytes_read"]
            self.advance()
        self.assertEqual(total, 16777216)
        with mock.patch.object(ingestion, "SourceRoot") as opened:
            with mock.patch.object(os, "pread") as read:
                paused = self.cycle(roots[4], service=other)
            opened.assert_not_called()
            read.assert_not_called()
        self.assertEqual(paused["state"], "PAUSED")
        self.assertIn("MINUTE_BYTE_LIMIT", self.codes(paused))
        self.assertEqual(paused["bytes_read"], 0)
        self.advance(40)
        resumed = self.cycle(roots[4], service=other)
        self.assertEqual(resumed["bytes_read"], 4194304)
        self.assertEqual(resumed["records_delivered"], 4)
        self.advance(4.999)
        with mock.patch.object(ingestion, "SourceRoot") as opened:
            with mock.patch.object(os, "pread") as read:
                polled = self.cycle(roots[4])
            opened.assert_not_called()
            read.assert_not_called()
        self.assertIn("POLL_INTERVAL", self.codes(polled))
        self.assertEqual(polled["bytes_read"], 0)

    def test_process_lock_rejects_competing_service_before_source_access(self):
        self.write("doctor.log", b"synthetic")
        other = ingestion.SafeIngestion(self.store, self.security)
        self.addCleanup(other.close)
        competing = []

        def consumer(transaction, records):
            with mock.patch.object(ingestion, "SourceRoot") as opened:
                competing.append(self.cycle(service=other))
                opened.assert_not_called()
            self.consume(transaction, records)

        self.assertEqual(self.cycle(consumer=consumer)["records_delivered"], 1)
        self.assertEqual(competing[0]["state"], "PAUSED")
        self.assertEqual(competing[0]["bytes_read"], 0)
        self.assertIn("INGESTION_BUSY", self.codes(competing[0]))
        self.advance()
        self.assertEqual(self.cycle(service=other)["records_delivered"], 0)

    def test_record_file_entry_and_depth_limits_keep_bounded_progress(self):
        for index in range(101):
            self.write(f"run-{index}/doctor.log", str(index).encode())
        first = self.cycle()
        self.assertEqual(first["records_delivered"], 100)
        self.assertTrue(first["pending"])
        self.reopen()
        self.advance()
        second = self.cycle()
        self.assertEqual(second["records_delivered"], 1)
        self.assertFalse(second["pending"])
        self.assertEqual(len({record.relative_path for record in self.received}), 101)
        self.assertEqual(len(self.received), 101)
        for entry_kind, count, field, limit in (("file", 129, "files_examined", 128),
                                                ("directory", 257, "entries_examined", 256)):
            root = self.base / entry_kind
            root.mkdir()
            for index in range(count):
                if entry_kind == "file":
                    self.write(f"unknown-{index}.json", b"{}", root)
                else:
                    (root / f"d{index}").mkdir()
            source_id = self.register(root)["source_id"]
            self.advance()
            first = self.cycle(source_id)
            self.assertEqual(first[field], limit)
            self.assertTrue(first["pending"])
            self.assertEqual(first["bytes_read"], 0)
            self.advance()
            second = self.cycle(source_id)
            self.assertEqual(second[field], 1)
            self.assertFalse(second["pending"])
        root = self.base / "depth"
        root.mkdir()
        valid = "/".join([f"d{i}" for i in range(7)] + ["doctor.log"])
        invalid = "/".join([f"d{i}" for i in range(8)] + ["doctor.log"])
        self.write(valid, b"valid", root)
        self.write(invalid, b"over", root)
        source_id = self.register(root)["source_id"]
        self.advance()
        result = self.cycle(source_id)
        self.assertEqual(result["records_delivered"], 1)
        self.assertEqual(self.received[-1].relative_path, valid)
        self.assertIn("FILESYSTEM_DEPTH_LIMIT", self.codes(result))

    def test_consumer_exception_rolls_back_all_observer_changes_after_budget_progress(self):
        for name in NAMES[:6]:
            self.write(name, b"x" * 900000)
        self.assertEqual(self.cycle()["records_delivered"], 4)
        committed_paths = {record.relative_path for record in self.received}
        before = self.store.snapshot()
        source_before = source_inventory(self.source)
        failed_paths = []

        def fail(transaction, records):
            self.assertEqual(len(records), 2)
            failed_paths.extend(record.relative_path for record in records)
            self.assertFalse(committed_paths & set(failed_paths))
            transaction.put("test", "synthetic-rollback", {"state": "UNKNOWN"})
            transaction.audit("synthetic-consumer", "ingestion", {"count": 2})
            raise RuntimeError("synthetic consumer failure")

        self.advance()
        with self.assertRaisesRegex(RuntimeError, "synthetic consumer failure"):
            self.cycle(consumer=fail)
        self.assertEqual(self.store.snapshot(), before)
        self.assertIsNone(self.store.get("test", "synthetic-rollback"))
        for relative in failed_paths:
            self.assertIsNone(self.cursor(relative))
        self.assertEqual(self.budget.minute_bytes, 5400000)
        self.reopen()
        self.advance()
        result = self.cycle()
        self.assertEqual(result["records_delivered"], 2)
        self.assertEqual({record.relative_path for record in self.received[4:]}, set(failed_paths))
        self.assertEqual(len({record.relative_path for record in self.received}), 6)
        self.advance()
        self.assertEqual(self.cycle()["records_delivered"], 0)
        self.assertEqual(source_inventory(self.source), source_before)
        self.assertEqual(self.foundation.snapshot(), self.foundation_before)
        self.assertTrue(self.store.verify_integrity())

    def test_old_jsonl_unchanged_quota_continuation_survives_reopening(self):
        root = self.base / "old-jsonl"
        root.mkdir()
        frames = [json.dumps({"n": index}).encode() + b"\n" for index in range(201)]
        path = self.write("events.jsonl", b"".join(frames), root)
        source_id = self.register(root, "observation_event")["source_id"]
        consumed = 0
        begin = len(self.received)
        for count in (100, 100, 1, 0):
            self.reopen()
            self.advance()
            result = self.cycle(source_id)
            self.assertEqual(result["records_delivered"], count)
            self.assertFalse(any(code.startswith("DISCONTINUITY_") for code in self.codes(result)))
            consumed += count
            cursor = self.cursor("events.jsonl", source_id)["document"]
            self.assertEqual(cursor["offset"], sum(map(len, frames[:consumed])))
            self.assertEqual(cursor["stamp"], ingestion._stamp(path.stat()))
        self.assertEqual([record.content for record in self.received[begin:]], frames)
        self.assertEqual(path.read_bytes(), b"".join(frames))

    def test_policy_manifest_and_retained_regression_inputs(self):
        root = Path(__file__).resolve().parents[1]
        policy = json.loads((root / "docs/ingestion-policy.json").read_text(encoding="utf-8"))
        self.assertEqual(policy["policy_id"], "observer-source-read")
        self.assertEqual(policy["policy_version"], "1")
        self.assertEqual(policy["resource_qualification"], "PROPOSED_DEFAULT_PENDING_QUALIFICATION")
        self.assertEqual(policy["limits"], {
            "file_bytes": 1048576, "line_bytes": 65536, "filesystem_depth": 8,
            "json_depth": 20, "files_per_cycle": 128, "entries_per_cycle": 256,
            "bytes_per_cycle": 4194304, "bytes_per_minute": 16777216,
            "poll_seconds": 5, "records_per_cycle": 100,
        })
        self.assertEqual(set(policy["allowlist"]["families"]), set(OLD_FAMILIES) | {"factory_checks", "incident_receipts"})
        self.assertEqual(set(policy["allowlist"]["families"]), ingestion.FAMILIES)
        self.assertEqual(policy["allowlist"]["generic_rule_families"], list(OLD_FAMILIES))
        self.assertEqual(policy["allowlist"]["documents"], ["*.json", "*.jsonl"])
        self.assertEqual(policy["allowlist"]["training_json"], ["trainer_state.json"])
        self.assertEqual(policy["allowlist"]["evidence_text_names"], ["evidence.txt", "stdout.txt", "stderr.txt"])
        profile = policy["allowlist"]["factory_checks"]
        self.assertEqual(profile["report_names"], list(REPORTS))
        self.assertEqual(profile["log_names"], list(LOGS))
        self.assertEqual(policy["verification"]["execution_status"], "NOT_EXECUTED")
        self.assertIsNone(policy["verification"]["candidate_sha256"])
        self.assertEqual(policy["verification"]["test_file"], "tests/test_safe_ingestion.py")
        self.assertIn("A31 real-training qualification remains NOT_EXECUTED",
                      policy["verification"]["limitations"])
        self.assertEqual(policy["verification"]["factory_checks"]["execution_status"], "NOT_EXECUTED")
        manifest = json.loads((root / "ARTIFACTS.json").read_text(encoding="utf-8"))
        artifacts = manifest["artifacts"]
        paths = [entry["path"] for entry in artifacts]
        self.assertEqual(len(paths), len(set(paths)))
        registrations = [entry for entry in artifacts
                         if entry["path"] == "tests/test_factory_source.py"]
        self.assertEqual(len(registrations), 1)
        self.assertEqual(registrations[0]["kind"], "test_file")


if __name__ == "__main__":
    unittest.main()
