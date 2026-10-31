"""Synthetic ingestion assertions. These files contain no executed evidence."""

from contextlib import ExitStack, closing
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from synapsys_lab import safe_ingestion as ingestion
from synapsys_lab.bounded_json import DecodeError, strict_object
from synapsys_lab.local_auth import AuthenticationError, LocalSecurity, read_access_code
from synapsys_lab.observer_state import ObserverStateStore
from synapsys_lab.state import PrivateStateStore


def event(sequence=0, state="RUNNING"):
    return json.dumps({"contract": "synapsys_lab_observation_event.v1",
                       "execution_id": "synthetic-run", "sequence": sequence,
                       "observed_at": "2026-01-01T00:00:00Z", "source_family": "training",
                       "state": state, "terminal": False, "evidence": [],
                       "profile_id": "synthetic", "profile_version": "1",
                       "tests": [], "metrics": [],
                       "progress": {"current": sequence, "total": 100}},
                      separators=(",", ":")).encode() + b"\n"


def exact_json(size):
    empty = b'{"padding":""}'
    return b'{"padding":"' + b"x" * (size - len(empty)) + b'"}'


def producer_append(path, content, connection):
    with open(path, "ab") as output:
        output.write(content)
        output.flush()
    connection.send({"pid": os.getpid(), "bytes_written": len(content)})
    connection.close()


def inventory(root):
    result = {}
    atimes = {}
    for path in sorted(root.rglob("*")):
        metadata = path.lstat()
        relative = path.relative_to(root).as_posix()
        result[relative] = {"type": stat.S_IFMT(metadata.st_mode),
                            "mode": stat.S_IMODE(metadata.st_mode),
                            "hash": hashlib.sha256(path.read_bytes()).hexdigest()
                            if stat.S_ISREG(metadata.st_mode) else None}
        atimes[relative] = metadata.st_atime_ns
    return result, atimes


class SafeIngestionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.private = self.base / "private"
        self.source = self.base / "source"
        self.source.mkdir()
        self.foundation = PrivateStateStore(self.private / "private-state.sqlite3")
        self.foundation.initialize()
        self.store = ObserverStateStore(self.private)
        plan = self.store.preflight()
        self.store.initialize(authorized=True, plan_identity=plan["plan_identity"])
        self.security = LocalSecurity(self.private)
        challenge, csrf = self.security.challenge()
        self.session = self.security.login(read_access_code(self.private), challenge, csrf)
        self.service = ingestion.SafeIngestion(self.store, self.security)
        self.addCleanup(self.service.close)
        self.now = [100.0]
        self.budget = ingestion.ReadBudget(clock=lambda: self.now[0])
        patcher = mock.patch.object(ingestion, "_PROCESS_BUDGET", self.budget)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.source_id = self.register(self.source)
        self.received = []

    def register(self, path):
        return self.service.register(self.session.token, self.session.csrf_token,
                                     path=str(path), alias="Synthetic source",
                                     family="observation_event")["source_id"]

    def consume(self, transaction, records):
        self.received.extend(records)
        # Persist only a synthetic canonical projection, never source bytes.
        for record in records:
            transaction.put("test", hashlib.sha256(record.content).hexdigest(),
                            {"fixture": True, "source_sha256": record.sha256})

    def cycle(self, source_id=None, consumer=None):
        return self.service.cycle(self.session.token, self.session.csrf_token,
                                  source_id or self.source_id,
                                  consume=self.consume if consumer is None else consumer)

    def advance(self, seconds=5):
        self.now[0] += seconds

    def codes(self, result):
        return {item["code"] for item in result["diagnostics"]}

    def cursor(self, source_id=None, relative="events.jsonl"):
        key = ingestion._digest([source_id or self.source_id, relative])
        return self.store.get("cursor", key)

    def reopen(self):
        self.service.close()
        self.store = ObserverStateStore(self.private)
        self.service = ingestion.SafeIngestion(self.store, self.security)
        self.addCleanup(self.service.close)

    def test_authorization_precedes_source_open_and_does_not_bootstrap(self):
        before = self.store.snapshot()
        with mock.patch.object(ingestion, "SourceRoot") as root:
            for operation in (
                lambda: self.service.register(None, None, path=str(self.source), alias="x", family="hyperia"),
                lambda: self.service.cycle(None, None, self.source_id, consume=self.consume),
                lambda: self.service.cycle(self.session.token, "0" * 64, self.source_id, consume=self.consume),
            ):
                with self.assertRaises(AuthenticationError):
                    operation()
            root.assert_not_called()
        self.assertEqual(self.store.snapshot(), before)
        self.assertTrue(self.security.audit_page())

    def test_registration_uses_uuid_private_path_and_minimal_audit(self):
        source = self.store.get("source", self.source_id)["document"]
        self.assertEqual(source["path"], str(self.source))
        self.assertEqual(source["identity"], list(ingestion._identity(self.source.stat())))
        other = self.register(self.source)
        self.assertNotEqual(other, self.source_id)
        public = self.service.sources(self.session.token, self.session.csrf_token)
        self.assertNotIn(str(self.source), json.dumps(public))
        self.assertNotIn(str(self.source), json.dumps(self.store.audit_page()))
        self.assertTrue(self.store.verify_integrity())

    def test_a05_strict_corrupt_json_never_delivers_positive_bytes(self):
        for index, raw in enumerate((b'{"state":"PASS",}', b'{"state":"PASS","state":"FAIL"}',
                                     b'{"state":"PASS","value":NaN}',
                                     b'{"state":"PASS","value":1e999}', b'\xff', b'[]',
                                     b'{"value":"\\ud800"}')):
            (self.source / f"bad-{index}.json").write_bytes(raw)
        result = self.cycle()
        self.assertIn("PARSE_ERROR", self.codes(result))
        self.assertEqual(self.received, [])
        self.assertEqual(result["records_delivered"], 0)
        self.assertFalse(any(row["kind"] == "execution" for row in self.store.snapshot()["heads"]))
        self.assertTrue(any(row["event_type"] == "parse_error" for row in self.store.audit_page()))

    def test_a06_incomplete_final_line_waits_then_delivers_exactly_once(self):
        raw = event()
        path = self.source / "events.jsonl"
        path.write_bytes(raw[:-9])
        first = self.cycle()
        self.assertIn("INCOMPLETE_LINE", self.codes(first))
        self.assertEqual(first["state"], "UNKNOWN")
        self.assertEqual(self.received, [])
        self.advance()
        unchanged = self.cycle()
        self.assertEqual(unchanged["bytes_read"], 0)
        with path.open("ab") as output:
            output.write(raw[-9:])
        self.advance()
        result = self.cycle()
        self.assertEqual(result["records_delivered"], 1)
        self.assertEqual(self.received[0].content, raw)
        self.advance()
        self.assertEqual(self.cycle()["records_delivered"], 0)
        self.assertEqual(len(self.received), 1)

    def test_a07_append_cursor_reads_only_anchor_and_new_bytes(self):
        path = self.source / "events.jsonl"
        first = event(0)
        second = event(1)
        path.write_bytes(first)
        self.cycle()
        with path.open("ab") as output:
            output.write(second)
        self.advance()
        reads = []
        real = os.pread
        def tracked(fd, size, offset):
            reads.append((size, offset))
            return real(fd, size, offset)
        with mock.patch.object(os, "pread", side_effect=tracked):
            result = self.cycle()
        self.assertEqual(result["bytes_read"], 64 + len(second))
        self.assertEqual(reads, [(64, len(first) - 64), (len(second), len(first))])
        self.assertEqual([strict_object(item.content)["sequence"] for item in self.received], [0, 1])
        self.assertEqual(self.received[-1].offset, len(first))
        self.assertEqual(self.received[-1].coherence, "COHERENT")

    def test_a08_rotation_truncation_and_rewrite_are_explicit(self):
        path = self.source / "events.jsonl"
        path.write_bytes(event(0) + event(1))
        self.cycle()
        path.write_bytes(event(0))
        self.advance()
        self.assertIn("DISCONTINUITY_TRUNCATED", self.codes(self.cycle()))
        path.rename(self.source / "previous.log")
        path.write_bytes(event(2))
        self.advance()
        self.assertIn("DISCONTINUITY_ROTATED", self.codes(self.cycle()))
        path.write_bytes(event(3))
        self.advance()
        self.assertIn("DISCONTINUITY_REWRITTEN", self.codes(self.cycle()))
        self.assertTrue(all(strict_object(item.content)["state"] == "RUNNING" for item in self.received))
        self.assertFalse(any(row["kind"] == "execution" for row in self.store.snapshot()["heads"]))

    def test_restart_resumes_committed_file_cursor(self):
        path = self.source / "events.jsonl"
        first = event(0)
        path.write_bytes(first)
        self.cycle()
        self.service.close()
        self.service = ingestion.SafeIngestion(ObserverStateStore(self.private), self.security)
        self.addCleanup(self.service.close)
        with path.open("ab") as output:
            output.write(event(1))
        self.advance()
        result = self.cycle()
        self.assertIn("SCAN_RESTARTED", self.codes(result))
        self.assertEqual(result["records_delivered"], 1)
        self.assertEqual(self.received[-1].offset, len(first))

    def test_consumer_failure_rolls_back_cursors_observations_and_audit(self):
        (self.source / "events.jsonl").write_bytes(event())
        before = self.store.snapshot()
        def fail(transaction, records):
            self.assertEqual(len(records), 1)
            transaction.put("test", "failure", {"fixture": True})
            raise RuntimeError("synthetic consumer failure")
        with self.assertRaisesRegex(RuntimeError, "synthetic consumer failure"):
            self.cycle(consumer=fail)
        self.assertEqual(self.store.snapshot(), before)
        self.advance()
        self.assertEqual(self.cycle()["records_delivered"], 1)

    def test_a18_a19_reference_and_root_rejections_precede_open(self):
        for relative in ("../source-other/evidence.txt", "/source-other/evidence.txt",
                         "a/../../evidence.txt", "a//b.json", "./a.json",
                         "%2e%2e/a.json", "%252e%252e/a.json", "a\\b.json",
                         "a.json?x=1", "a.json#x", "a:other.json"):
            with self.subTest(relative=relative), mock.patch.object(os, "open") as opened:
                with self.assertRaises(ingestion.IngestionError):
                    ingestion.relative_parts(relative)
                opened.assert_not_called()
        for path in ("/", "/proc", "/sys", "/dev", "/run", str(self.private),
                     str(self.base), str(self.source / ".." / "private")):
            with self.subTest(path=path), mock.patch.object(ingestion, "SourceRoot", wraps=ingestion.SourceRoot):
                with self.assertRaises(ingestion.IngestionError):
                    self.register(Path(path))
        sibling = self.base / "source-other"
        sibling.mkdir()
        (sibling / "evidence.txt").write_bytes(b"outside-synthetic")
        (self.source / "escape.json").symlink_to(sibling / "evidence.txt")
        self.cycle()
        self.assertFalse(any(b"outside-synthetic" in item.content for item in self.received))

    def test_a20_symlinks_hardlinks_fifo_socket_and_special_classes(self):
        outside = self.base / "outside.json"
        outside.write_bytes(b'{"outside":true}')
        (self.source / "link.json").symlink_to(outside)
        os.link(outside, self.source / "hard.json")
        os.mkfifo(self.source / "fifo.json")
        local_socket = socket.socket(socket.AF_UNIX)
        self.addCleanup(local_socket.close)
        local_socket.bind(str(self.source / "socket.json"))
        (self.source / "linked-directory").symlink_to(self.base, target_is_directory=True)
        for name in ("credentials.json", ".env", "model.safetensors", "state.sqlite3", "key.pem"):
            (self.source / name).write_bytes(b"synthetic excluded")
        before = outside.read_bytes()
        with mock.patch.object(os, "pread", wraps=os.pread) as reads:
            result = self.cycle()
        self.assertEqual(reads.call_count, 0)
        self.assertEqual(self.received, [])
        self.assertIn("FILE_TYPE_REJECTED", self.codes(result))
        self.assertEqual(outside.read_bytes(), before)

    def test_controlled_stat_open_symlink_swap_reads_no_outside_bytes(self):
        path = self.source / "input.json"
        path.write_bytes(b'{"inside":true}')
        outside = self.base / "outside.json"
        outside.write_bytes(b'{"outside":true}')
        real_open = os.open
        changed = [False]
        def swapped(name, flags, *args, **kwargs):
            if name == "input.json" and not changed[0]:
                changed[0] = True
                path.unlink()
                path.symlink_to(outside)
            return real_open(name, flags, *args, **kwargs)
        with mock.patch.object(os, "open", side_effect=swapped), mock.patch.object(os, "pread") as reads:
            self.cycle()
        self.assertTrue(changed[0])
        reads.assert_not_called()
        self.assertEqual(self.received, [])

    def test_root_replacement_and_mid_read_change_are_fail_closed(self):
        path = self.source / "input.json"
        path.write_bytes(b'{"inside":true}')
        self.source.rename(self.base / "retired")
        self.source.mkdir()
        (self.source / "input.json").write_bytes(b'{"replacement":true}')
        with mock.patch.object(os, "pread") as reads:
            result = self.cycle()
        reads.assert_not_called()
        self.assertIn("ROOT_IDENTITY_CHANGED", self.codes(result))
        self.source_id = self.register(self.source)
        self.advance()
        real = os.pread
        changed = [False]
        def changing(fd, size, offset):
            raw = real(fd, size, offset)
            if not changed[0]:
                changed[0] = True
                (self.source / "input.json").write_bytes(b'{"replacement":false}')
            return raw
        with mock.patch.object(os, "pread", side_effect=changing):
            result = self.cycle()
        self.assertIn("INCOHERENT_READ", self.codes(result))
        self.assertEqual(self.received, [])
        self.advance()
        self.assertEqual(self.cycle()["records_delivered"], 1)

    def test_a21_exact_file_size_and_one_excess_byte(self):
        valid = exact_json(ingestion.FILE_BYTES)
        (self.source / "exact.json").write_bytes(valid)
        (self.source / "over.json").write_bytes(valid + b" ")
        result = self.cycle()
        self.assertEqual(result["bytes_read"], ingestion.FILE_BYTES)
        self.assertEqual(result["records_delivered"], 1)
        self.assertIn("FILE_SIZE_LIMIT", self.codes(result))
        self.assertEqual(self.received[0].length, ingestion.FILE_BYTES)
        self.assertEqual(self.received[0].sha256, hashlib.sha256(valid).hexdigest())

    def test_a22_filesystem_and_json_exact_depth(self):
        directory = self.source
        for index in range(7):
            directory /= f"d{index}"
            directory.mkdir()
        (directory / "valid.json").write_bytes(b"{}")
        too_deep = directory / "d7"
        too_deep.mkdir()
        (too_deep / "over.json").write_bytes(b"{}")
        result = self.cycle()
        self.assertEqual(result["records_delivered"], 1)
        self.assertIn("FILESYSTEM_DEPTH_LIMIT", self.codes(result))
        at_limit = b'{"x":' * 20 + b"0" + b"}" * 20
        strict_object(at_limit)
        with self.assertRaises(DecodeError) as caught:
            strict_object(b'{"x":' + at_limit + b"}")
        self.assertEqual(caught.exception.code, "JSON_DEPTH_LIMIT")
        strict_object(b'{"brackets":"[[[{{{\\\""}')

    def test_jsonl_line_limit_and_crlf(self):
        exact = exact_json(ingestion.LINE_BYTES - 1) + b"\n"
        excess = exact_json(ingestion.LINE_BYTES) + b"\n"
        (self.source / "lines.jsonl").write_bytes(exact + excess + b"{}\r\n")
        result = self.cycle()
        self.assertEqual(result["records_delivered"], 2)
        self.assertIn("LINE_SIZE_LIMIT", self.codes(result))
        self.assertEqual(self.received[0].length, ingestion.LINE_BYTES)

    def test_a23_file_limit_includes_rejections_and_scan_continues(self):
        for index in range(129):
            (self.source / f"invalid-{index}.json").write_bytes(b"{")
        first = self.cycle()
        self.assertEqual(first["files_examined"], 128)
        self.assertTrue(first["pending"])
        self.assertIn("WORK_PENDING", self.codes(first))
        self.advance()
        second = self.cycle()
        self.assertEqual(second["files_examined"], 1)
        self.assertFalse(second["pending"])

    def test_entry_quota_limits_empty_directory_trees(self):
        for index in range(257):
            (self.source / f"d{index}").mkdir()
        first = self.cycle()
        self.assertEqual(first["entries_examined"], 256)
        self.assertTrue(first["pending"])
        self.advance()
        self.assertEqual(self.cycle()["entries_examined"], 1)

    def test_record_limit_preserves_unconsumed_lines(self):
        path = self.source / "events.jsonl"
        content = b"{}\n" * 101
        path.write_bytes(content)
        source_before, _ = inventory(self.source)
        foundation_before = self.foundation.snapshot()
        stamp = ingestion._stamp(path.stat())
        first = self.cycle()
        self.assertEqual(first["records_delivered"], 100)
        self.assertTrue(first["pending"])
        cursor = self.cursor()["document"]
        self.assertEqual(cursor["offset"], 300)
        self.assertEqual(cursor["stamp"], stamp)
        self.assertFalse(cursor["awaiting_append"])
        self.assertEqual(cursor["anchor_length"], 64)
        self.assertEqual(cursor["anchor_sha256"], hashlib.sha256(content[236:300]).hexdigest())
        self.advance()
        reads = []
        real = os.pread
        def tracked(fd, size, offset):
            reads.append((size, offset))
            return real(fd, size, offset)
        with mock.patch.object(os, "pread", side_effect=tracked):
            second = self.cycle()
        self.assertEqual(second["records_delivered"], 1)
        self.assertEqual(self.received[-1].offset, 300)
        self.assertEqual(reads, [(64, 236), (3, 300)])
        self.assertEqual(second["bytes_read"], 67)
        self.assertFalse(second["pending"])
        self.assertNotIn("DISCONTINUITY_REWRITTEN", self.codes(second))
        self.assertEqual([record.offset for record in self.received], list(range(0, 303, 3)))
        durable = self.cursor()
        self.assertEqual(durable["document"]["offset"], 303)
        self.assertEqual(durable["document"]["stamp"], stamp)
        self.assertEqual(durable["document"]["anchor_length"], 3)
        self.assertEqual(durable["document"]["anchor_sha256"], hashlib.sha256(b"{}\n").hexdigest())
        for _ in range(2):
            self.reopen()
            self.advance()
            result = self.cycle()
            self.assertEqual(result["records_delivered"], 0)
            self.assertEqual(result["bytes_read"], 0)
            self.assertEqual(self.cursor(), durable)
        self.assertEqual(len(self.received), 101)
        self.assertEqual(inventory(self.source)[0], source_before)
        self.assertEqual(self.foundation.snapshot(), foundation_before)
        self.assertTrue(self.store.verify_integrity())

    def test_quota_progress_survives_multiple_cycles_and_store_reopenings(self):
        frames = [event(index) for index in range(251)]
        content = b"".join(frames)
        path = self.source / "events.jsonl"
        path.write_bytes(content)
        stamp = ingestion._stamp(path.stat())
        source_before, _ = inventory(self.source)
        foundation_before = self.foundation.snapshot()
        consumed = 0
        offset = 0
        for expected in (100, 100, 51):
            with self.subTest(consumed=consumed):
                if consumed:
                    durable = self.cursor()
                    self.reopen()
                    self.assertEqual(self.cursor(), durable)
                    self.advance()
                result = self.cycle()
                self.assertEqual(result["records_delivered"], expected)
                self.assertIn("SCAN_RESTARTED", self.codes(result))
                self.assertFalse(any(code.startswith("DISCONTINUITY_") for code in self.codes(result)))
                batch = self.received[consumed:consumed + expected]
                self.assertEqual([record.content for record in batch], frames[consumed:consumed + expected])
                for record in batch:
                    self.assertEqual(record.offset, offset)
                    self.assertEqual((record.device, record.inode), tuple(stamp[:2]))
                    self.assertEqual(record.file_length, len(content))
                    self.assertEqual(record.coherence, "COHERENT")
                    self.assertEqual(record.sha256, hashlib.sha256(record.content).hexdigest())
                    offset += record.length
                consumed += expected
                cursor = self.cursor()["document"]
                self.assertEqual(cursor["stamp"], stamp)
                self.assertEqual(cursor["offset"], offset)
                self.assertEqual(cursor["anchor_length"], 64)
                self.assertEqual(cursor["anchor_sha256"], hashlib.sha256(content[offset - 64:offset]).hexdigest())
                self.assertEqual(result["pending"], consumed < len(frames))
        self.reopen()
        self.advance()
        self.assertEqual(self.cycle()["records_delivered"], 0)
        self.assertEqual([strict_object(record.content)["sequence"] for record in self.received], list(range(251)))
        heads = self.store.snapshot()["heads"]
        self.assertEqual(sum(row["kind"] == "observation" for row in heads), 251)
        self.assertEqual(sum(row["kind"] == "test" for row in heads), 251)
        self.assertEqual(inventory(self.source)[0], source_before)
        self.assertEqual(self.foundation.snapshot(), foundation_before)
        self.assertTrue(self.store.verify_integrity())

    def test_record_quota_boundaries_leave_no_replay_after_reopening(self):
        for count in (0, 1, 99, 100, 101, 200, 201):
            with self.subTest(count=count):
                root = self.base / f"boundary-{count}"
                root.mkdir()
                frames = [json.dumps({"sequence": index}).encode() + b"\n" for index in range(count)]
                content = b"".join(frames)
                path = root / "events.jsonl"
                path.write_bytes(content)
                source_id = self.register(root)
                begin = len(self.received)
                consumed = 0
                expected_batches = [100] * (count // 100)
                if count % 100:
                    expected_batches.append(count % 100)
                for expected in [*expected_batches, 0]:
                    self.reopen()
                    self.advance()
                    result = self.cycle(source_id)
                    self.assertEqual(result["records_delivered"], expected)
                    self.assertLessEqual(result["records_delivered"], ingestion.RECORDS_PER_CYCLE)
                    self.assertFalse(any(code.startswith("DISCONTINUITY_") for code in self.codes(result)))
                    consumed += expected
                    cursor = self.cursor(source_id)["document"]
                    self.assertEqual(cursor["offset"], sum(map(len, frames[:consumed])))
                    self.assertEqual(cursor["stamp"], ingestion._stamp(path.stat()))
                self.assertFalse(result["pending"])
                self.assertEqual([record.content for record in self.received[begin:]], frames)
                self.assertEqual(path.read_bytes(), content)

    def test_quota_boundary_does_not_consume_an_incomplete_tail(self):
        frames = [event(index) for index in range(101)]
        prefix = b"".join(frames[:100])
        path = self.source / "events.jsonl"
        path.write_bytes(prefix + frames[-1][:-1])
        self.assertEqual(self.cycle()["records_delivered"], 100)
        self.assertEqual(self.cursor()["document"]["offset"], len(prefix))
        self.reopen()
        self.advance()
        tail = self.cycle()
        self.assertEqual(tail["records_delivered"], 0)
        self.assertIn("INCOMPLETE_LINE", self.codes(tail))
        self.assertNotIn("DISCONTINUITY_REWRITTEN", self.codes(tail))
        cursor = self.cursor()
        self.assertEqual(cursor["document"]["offset"], len(prefix))
        self.assertTrue(cursor["document"]["awaiting_append"])
        self.assertEqual(cursor["document"]["anchor_length"], 64)
        self.assertEqual(cursor["document"]["anchor_sha256"], hashlib.sha256(prefix[-64:]).hexdigest())
        self.reopen()
        self.advance()
        waiting = self.cycle()
        self.assertEqual(waiting["records_delivered"], 0)
        self.assertEqual(waiting["bytes_read"], 0)
        self.assertEqual(self.cursor(), cursor)
        with path.open("ab") as output:
            output.write(b"\n")
        self.advance()
        self.assertEqual(self.cycle()["records_delivered"], 1)
        self.assertEqual(self.received[-1].offset, len(prefix))
        self.assertEqual([record.content for record in self.received], frames)
        self.assertEqual(self.cursor()["document"]["offset"], sum(map(len, frames)))
        self.assertFalse(self.cursor()["document"]["awaiting_append"])

    def test_resumed_byte_budget_preserves_anchor_and_complete_line_offset(self):
        frames = [event(index) for index in range(101)]
        path = self.source / "events.jsonl"
        path.write_bytes(b"".join(frames))
        self.assertEqual(self.cycle()["records_delivered"], 100)
        durable = self.cursor()
        for limit, expected_bytes in ((63, 0), (64, 64), (65, 65)):
            with self.subTest(limit=limit):
                self.reopen()
                self.advance()
                with mock.patch.object(ingestion, "BYTES_PER_CYCLE", limit):
                    result = self.cycle()
                self.assertEqual(result["records_delivered"], 0)
                self.assertEqual(result["bytes_read"], expected_bytes)
                self.assertTrue(result["pending"])
                self.assertEqual(self.cursor(), durable)
                self.assertNotIn("DISCONTINUITY_REWRITTEN", self.codes(result))
                if limit <= 64:
                    self.assertIn("BYTE_BUDGET_PAUSE", self.codes(result))
        self.reopen()
        self.advance()
        result = self.cycle()
        self.assertEqual(result["records_delivered"], 1)
        self.assertEqual(result["bytes_read"], 64 + len(frames[-1]))
        self.assertEqual([record.content for record in self.received], frames)
        self.assertEqual(path.read_bytes(), b"".join(frames))

    def test_failure_after_quota_progress_rolls_back_and_retries_from_committed_offset(self):
        frames = [event(index) for index in range(201)]
        path = self.source / "events.jsonl"
        path.write_bytes(b"".join(frames))
        source_before, _ = inventory(self.source)
        foundation_before = self.foundation.snapshot()
        self.assertEqual(self.cycle()["records_delivered"], 100)
        before = self.store.snapshot()
        offset = sum(map(len, frames[:100]))
        def fail(transaction, records):
            self.assertEqual(len(records), 100)
            self.assertEqual(records[0].offset, offset)
            self.assertEqual([record.content for record in records], frames[100:200])
            transaction.put("test", "failed-resume", {"fixture": True})
            raise RuntimeError("synthetic resumed consumer failure")
        self.advance()
        with self.assertRaisesRegex(RuntimeError, "synthetic resumed consumer failure"):
            self.cycle(consumer=fail)
        self.assertEqual(self.store.snapshot(), before)
        self.assertEqual(len(self.received), 100)
        self.assertEqual(self.cursor()["document"]["offset"], offset)
        self.reopen()
        self.assertEqual(self.store.snapshot(), before)
        self.advance()
        self.assertEqual(self.cycle()["records_delivered"], 100)
        self.advance()
        self.assertEqual(self.cycle()["records_delivered"], 1)
        self.advance()
        self.assertEqual(self.cycle()["records_delivered"], 0)
        self.assertEqual([record.content for record in self.received], frames)
        self.assertIsNone(self.store.get("test", "failed-resume"))
        self.assertEqual(inventory(self.source)[0], source_before)
        self.assertEqual(self.foundation.snapshot(), foundation_before)
        self.assertTrue(self.store.verify_integrity())

    def test_unchanged_pending_file_still_checks_its_anchor_hash(self):
        content = b"{}\n" * 101
        path = self.source / "events.jsonl"
        path.write_bytes(content)
        self.assertEqual(self.cycle()["records_delivered"], 100)
        stamp = ingestion._stamp(path.stat())
        reads = []
        real = os.pread
        def mismatched_anchor(fd, size, offset):
            reads.append((size, offset))
            raw = real(fd, size, offset)
            if (size, offset) == (64, 236):
                return b"x" * 64
            return raw
        self.advance()
        with mock.patch.object(os, "pread", side_effect=mismatched_anchor):
            result = self.cycle()
        self.assertEqual(reads, [(64, 236), (303, 0)])
        self.assertEqual(result["bytes_read"], 367)
        self.assertIn("DISCONTINUITY_REWRITTEN", self.codes(result))
        self.assertEqual(result["records_delivered"], 100)
        self.assertEqual(self.received[100].offset, 0)
        self.assertIn("DISCONTINUITY_REWRITTEN", self.received[100].diagnostics)
        self.assertEqual(ingestion._stamp(path.stat()), stamp)
        self.assertEqual(path.read_bytes(), content)

    def test_pending_cursor_retains_rotation_truncation_and_rewrite_detection(self):
        original = b'{"n":1}\n' * 101
        for change in ("ROTATED", "TRUNCATED", "REWRITTEN"):
            with self.subTest(change=change):
                root = self.base / change.lower()
                root.mkdir()
                path = root / "events.jsonl"
                path.write_bytes(original)
                source_id = self.register(root)
                self.advance()
                self.assertEqual(self.cycle(source_id)["records_delivered"], 100)
                old_stamp = self.cursor(source_id)["document"]["stamp"]
                if change == "ROTATED":
                    path.rename(root / "previous.log")
                replacement = b'{"n":2}\n' * (1 if change == "TRUNCATED" else 101)
                path.write_bytes(replacement)
                metadata = path.stat()
                os.utime(path, ns=(metadata.st_atime_ns, old_stamp[3] + 1000000000))
                stamp = ingestion._stamp(path.stat())
                if change == "ROTATED":
                    self.assertNotEqual(stamp[:2], old_stamp[:2])
                else:
                    self.assertEqual(stamp[:2], old_stamp[:2])
                if change == "REWRITTEN":
                    self.assertEqual(stamp[2], old_stamp[2])
                    self.assertNotEqual(stamp, old_stamp)
                self.reopen()
                self.advance()
                begin = len(self.received)
                result = self.cycle(source_id)
                self.assertIn("DISCONTINUITY_" + change, self.codes(result))
                self.assertEqual(result["records_delivered"], 1 if change == "TRUNCATED" else 100)
                self.assertEqual(self.received[begin].offset, 0)
                self.assertTrue(all(record.content == b'{"n":2}\n' for record in self.received[begin:]))
                self.assertEqual(self.cursor(source_id)["document"]["stamp"], stamp)
                if change != "TRUNCATED":
                    self.advance()
                    result = self.cycle(source_id)
                    self.assertEqual(result["records_delivered"], 1)
                    self.assertEqual(self.received[-1].offset, 800)
                    self.assertFalse(any(code.startswith("DISCONTINUITY_") for code in self.codes(result)))
                self.assertEqual(path.read_bytes(), replacement)

    def test_resumed_read_discards_a_mid_read_metadata_change(self):
        content = b"{}\n" * 101
        path = self.source / "events.jsonl"
        path.write_bytes(content)
        self.assertEqual(self.cycle()["records_delivered"], 100)
        durable = self.cursor()
        real = os.pread
        changed = []
        def changing(fd, size, offset):
            raw = real(fd, size, offset)
            if offset == 300 and not changed:
                metadata = path.stat()
                os.utime(path, ns=(metadata.st_atime_ns, metadata.st_mtime_ns + 1000000000))
                changed.append(True)
            return raw
        self.advance()
        with mock.patch.object(os, "pread", side_effect=changing):
            result = self.cycle()
        self.assertEqual(changed, [True])
        self.assertIn("INCOHERENT_READ", self.codes(result))
        self.assertEqual(result["records_delivered"], 0)
        self.assertEqual(result["bytes_read"], 67)
        self.assertEqual(self.cursor(), durable)
        self.assertEqual(len(self.received), 100)
        self.assertEqual(path.read_bytes(), content)
        self.assertTrue(self.store.verify_integrity())

    def test_a24_process_poll_limit_precedes_any_source_access(self):
        (self.source / "input.json").write_bytes(b"{}")
        self.cycle()
        self.advance(4.999)
        with mock.patch.object(ingestion.SourceRoot, "validate") as validate, mock.patch.object(os, "pread") as read:
            result = self.cycle()
        self.assertEqual(result["state"], "PAUSED")
        self.assertIn("POLL_INTERVAL", self.codes(result))
        self.assertEqual(result["bytes_read"], 0)
        validate.assert_not_called()
        read.assert_not_called()

    def test_a25_aggregate_cycle_and_minute_budgets_across_roots(self):
        roots = []
        for index in range(5):
            root = self.base / f"corpus-{index}"
            root.mkdir()
            for number in range(5):
                (root / f"input-{number}.json").write_bytes(exact_json(ingestion.FILE_BYTES))
            roots.append(self.register(root))
        total = 0
        for source_id in roots[:4]:
            result = self.cycle(source_id)
            self.assertEqual(result["bytes_read"], ingestion.BYTES_PER_CYCLE)
            self.assertTrue(result["pending"])
            total += result["bytes_read"]
            self.advance()
        self.assertEqual(total, ingestion.BYTES_PER_MINUTE)
        with mock.patch.object(os, "pread") as reads:
            result = self.cycle(roots[4])
        reads.assert_not_called()
        self.assertEqual(result["bytes_read"], 0)
        self.assertIn("MINUTE_BYTE_LIMIT", self.codes(result))
        self.advance(40)
        self.assertEqual(self.cycle(roots[4])["bytes_read"], ingestion.BYTES_PER_CYCLE)

    def test_one_ingestion_per_process(self):
        entered = threading.Event()
        release = threading.Event()
        outcome = []
        def consumer(transaction, records):
            entered.set()
            if not release.wait(3):
                raise AssertionError("test synchronization timeout")
        def run():
            outcome.append(self.cycle(consumer=consumer))
        thread = threading.Thread(target=run)
        thread.start()
        try:
            self.assertTrue(entered.wait(3))
            result = self.cycle()
            self.assertIn("INGESTION_BUSY", self.codes(result))
        finally:
            release.set()
            thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(outcome), 1)

    def test_a26_static_source_content_types_modes_preserved_atime_separate(self):
        (self.source / "input.json").write_bytes(b'{"synthetic":true}')
        (self.source / "evidence.txt").write_bytes(b"synthetic evidence")
        before, atime_before = inventory(self.source)
        foundation_before = self.foundation.snapshot()
        self.cycle()
        self.advance()
        self.cycle()
        after, atime_after = inventory(self.source)
        self.assertEqual(before, after)
        self.assertEqual(set(atime_before), set(atime_after))
        self.assertEqual(self.foundation.snapshot(), foundation_before)
        self.assertTrue(self.store.verify_integrity())
        self.assertNotIn("synthetic evidence", json.dumps(self.store.snapshot()))

    def test_a27_separate_producer_and_instrumented_lab_source_opens(self):
        path = self.source / "events.jsonl"
        path.write_bytes(event(0))
        self.cycle()
        parent, child = multiprocessing.Pipe(duplex=False)
        producer = multiprocessing.Process(target=producer_append, args=(str(path), event(1), child))
        producer.start()
        child.close()
        try:
            self.assertTrue(parent.poll(5))
            receipt = parent.recv()
            producer.join(5)
            self.assertEqual(producer.exitcode, 0)
            self.assertNotEqual(receipt["pid"], os.getpid())
            self.assertEqual(receipt["bytes_written"], len(event(1)))
        finally:
            parent.close()
            if producer.is_alive():
                producer.terminate()
                producer.join(2)
        real_open = os.open
        opens = []
        source_inode = ingestion._identity(path.stat())
        def guarded(name, flags, *args, **kwargs):
            descriptor = real_open(name, flags, *args, **kwargs)
            if ingestion._identity(os.fstat(descriptor)) == source_inode:
                opens.append((os.getpid(), flags))
                self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
                self.assertFalse(flags & (os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            return descriptor
        self.advance()
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(os, "open", side_effect=guarded))
            for name in ("write", "rename", "replace", "unlink", "remove"):
                stack.enter_context(mock.patch.object(os, name, side_effect=AssertionError("Lab filesystem mutation")))
            result = self.cycle()
        self.assertEqual(result["records_delivered"], 1)
        self.assertTrue(opens)
        self.assertTrue(all(pid == os.getpid() for pid, _ in opens))
        self.assertEqual(path.read_bytes(), event(0) + event(1))

    def test_a28_a29_runtime_source_reads_need_no_devices_network_or_process(self):
        hostile = {"name": "<script>synthetic</script>",
                   "reference": "https://example.invalid/private", "command": "$(synthetic)"}
        (self.source / "hostile.json").write_text(json.dumps(hostile))
        real_open = os.open
        def guarded(name, flags, *args, **kwargs):
            if isinstance(name, (str, bytes, os.PathLike)):
                text = os.fsdecode(name)
                if text.startswith(("/dev/", "/proc/", "/sys/")):
                    raise AssertionError("unexpected device or pseudo-filesystem access")
            return real_open(name, flags, *args, **kwargs)
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(os, "open", side_effect=guarded))
            for name in ("connect", "connect_ex", "sendto"):
                stack.enter_context(mock.patch.object(socket.socket, name, side_effect=AssertionError("network attempt")))
            stack.enter_context(mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("name resolution")))
            stack.enter_context(mock.patch.object(subprocess, "Popen", side_effect=AssertionError("process attempt")))
            stack.enter_context(mock.patch.object(os, "system", side_effect=AssertionError("shell attempt")))
            result = self.cycle()
        self.assertEqual(result["records_delivered"], 1)
        self.assertEqual(strict_object(self.received[0].content), hostile)
        self.assertFalse(hasattr(self.received[0], "open"))

    def test_pure_evidence_hash_comparison_never_opens_references(self):
        content = b"synthetic evidence"
        (self.source / "evidence.txt").write_bytes(content)
        self.cycle()
        record = self.received[0]
        with mock.patch.object(os, "open") as opened:
            self.assertTrue(ingestion.evidence_matches(record, hashlib.sha256(content).hexdigest()))
            self.assertFalse(ingestion.evidence_matches(record, "0" * 64))
            self.assertFalse(ingestion.evidence_matches(record, None))
            opened.assert_not_called()

    def test_policy_matches_hard_limits_and_evidence_is_unexecuted(self):
        root = Path(__file__).resolve().parents[1]
        policy = json.loads((root / "docs" / "ingestion-policy.json").read_text())
        expected = {"file_bytes": ingestion.FILE_BYTES, "line_bytes": ingestion.LINE_BYTES,
                    "filesystem_depth": ingestion.FILESYSTEM_DEPTH, "json_depth": 20,
                    "files_per_cycle": ingestion.FILES_PER_CYCLE,
                    "entries_per_cycle": ingestion.ENTRIES_PER_CYCLE,
                    "bytes_per_cycle": ingestion.BYTES_PER_CYCLE,
                    "bytes_per_minute": ingestion.BYTES_PER_MINUTE,
                    "poll_seconds": ingestion.POLL_SECONDS,
                    "records_per_cycle": ingestion.RECORDS_PER_CYCLE}
        self.assertEqual(policy["limits"], expected)
        self.assertEqual(policy["verification"]["execution_status"], "NOT_EXECUTED")
        self.assertIsNone(policy["verification"]["candidate_sha256"])


if __name__ == "__main__":
    unittest.main()
