"""Authenticated, bounded observation of explicitly registered source roots.

Only this module opens source descriptors. Consumers receive immutable byte
records and an existing private transaction, never source descriptors or a
reader callback. A consumer failure rolls back observations and cursors together.
No source bytes, complete logs, or incomplete line bodies are persisted here.
"""

from collections import deque
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import stat
from threading import Lock
import time
from uuid import UUID, uuid4

from .bounded_json import DecodeError, FILE_BYTES, LINE_BYTES, strict_object
from .private_recovery import canonical_bytes


POLICY_ID = "observer-source-read"
POLICY_VERSION = "1"
FILES_PER_CYCLE = 128
ENTRIES_PER_CYCLE = 256
BYTES_PER_CYCLE = 4194304
BYTES_PER_MINUTE = 16777216
POLL_SECONDS = 5
FILESYSTEM_DEPTH = 8
RECORDS_PER_CYCLE = 100
FAMILIES = frozenset({"synapsys", "engineer", "hyperia", "training",
                      "validation", "external_audit", "observation_event",
                      "factory_checks", "incident_receipts"})
_COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_FORBIDDEN_COMPONENTS = frozenset({
    ".git", ".ssh", ".gnupg", ".codex", ".aws", ".azure", ".kube",
    ".config", ".local", ".cache", "__pycache__", "node_modules",
})
_SECRET_PARTS = ("secret", "credential", "password", "token", "private-key",
                 "private_key", "id_rsa", "id_ed25519")
_EVIDENCE_NAMES = frozenset({"evidence.txt", "stdout.txt", "stderr.txt"})
_FACTORY_REPORT_NAMES = frozenset({
    "factory-gates-result.json", "factory-gates-failure.json",
})
_FACTORY_LOG_NAMES = frozenset({
    "doctor.log", "source_policy.log", "contract_registry.log",
    "dependency_lock.log", "sbom.log", "test_authority.log", "collection.log",
    "regression.log", "api_smoke.log", "security.log", "package.log",
})
_FACTORY_BYTE_KINDS = frozenset({"factory_report_bytes", "factory_log_bytes"})
# Private SynapSyS incident receipts v1/v2: an explicitly registered closed
# family. The reader never attempts to interpret receipt content.
_INCIDENT_FILENAME = re.compile(r"incident-[0-9a-f]{32}\.json\Z")
_INCIDENT_MAX_BYTES = 256 * 1024
_OPAQUE_WHOLE_FILE_KINDS = _FACTORY_BYTE_KINDS | {"incident_receipt_bytes"}
_FORBIDDEN_TOP = frozenset({"proc", "sys", "dev", "run"})
_PROCESS_LOCK = Lock()


class IngestionError(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _digest(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _identity(metadata):
    return (metadata.st_dev, metadata.st_ino)


def _stamp(metadata):
    return [metadata.st_dev, metadata.st_ino, metadata.st_size,
            metadata.st_mtime_ns, metadata.st_ctime_ns,
            metadata.st_mode, metadata.st_nlink]


def _component(name):
    return (isinstance(name, str) and _COMPONENT.fullmatch(name) is not None
            and name.lower() not in _FORBIDDEN_COMPONENTS
            and not any(part in name.lower() for part in _SECRET_PARTS))


def relative_parts(value):
    """Reject decorated, encoded and non-normalized references before opening."""
    if not isinstance(value, str) or not value or len(value) > 1024:
        raise IngestionError("RELATIVE_PATH_REJECTED")
    parts = tuple(value.split("/"))
    if any(not _component(part) for part in parts):
        raise IngestionError("RELATIVE_PATH_REJECTED")
    if len(parts) > FILESYSTEM_DEPTH:
        raise IngestionError("FILESYSTEM_DEPTH_LIMIT")
    return parts


def _absolute_parts(value):
    if (not isinstance(value, str) or not value.startswith("/")
            or value.startswith("//") or len(value) > 4096 or value.endswith("/")
            or any(character in value for character in "\\%\x00\r\n")):
        raise IngestionError("ROOT_PATH_REJECTED")
    parts = tuple(value[1:].split("/"))
    if (not parts or len(parts) > 128
            or any(part in {"", ".", ".."} for part in parts)
            or parts[0] in _FORBIDDEN_TOP
            or any(part.lower() in _FORBIDDEN_COMPONENTS
                   or any(secret in part.lower() for secret in _SECRET_PARTS)
                   for part in parts)):
        raise IngestionError("ROOT_PATH_REJECTED")
    return parts


def _file_kind(parts, family):
    name = parts[-1]
    # This explicitly selected profile never falls through to generic rules.
    if family == "incident_receipts":
        if _INCIDENT_FILENAME.fullmatch(name):
            return "incident_receipt_bytes"
        raise IngestionError("FILE_NOT_ALLOWLISTED")
    if family == "factory_checks":
        if name in _FACTORY_REPORT_NAMES:
            return "factory_report_bytes"
        if name in _FACTORY_LOG_NAMES:
            return "factory_log_bytes"
        raise IngestionError("FILE_NOT_ALLOWLISTED")
    if name in _EVIDENCE_NAMES:
        return "evidence_text"
    if name.endswith(".jsonl"):
        return "jsonl"
    if name.endswith(".json"):
        if family == "training" and name != "trainer_state.json":
            raise IngestionError("FILE_NOT_ALLOWLISTED")
        return "json"
    raise IngestionError("FILE_NOT_ALLOWLISTED")


class SourceRoot:
    """Pinned no-follow directory chain, including the authorized root name."""

    def __init__(self, path, private_root, expected=None):
        parts = _absolute_parts(path)
        candidate = Path(path)
        private = Path(private_root)
        if (candidate == Path.home() or candidate.is_relative_to(private)
                or private.is_relative_to(candidate)):
            raise IngestionError("PRIVATE_ROOT_OVERLAP")
        self._fds = []
        self._bindings = []
        try:
            descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            self._fds.append(descriptor)
            for name in parts:
                before = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                if not stat.S_ISDIR(before.st_mode):
                    raise IngestionError("ROOT_NOT_DIRECTORY")
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                dir_fd=descriptor)
                self._fds.append(child)
                after = os.fstat(child)
                if _identity(before) != _identity(after):
                    raise IngestionError("ROOT_IDENTITY_CHANGED")
                self._bindings.append((descriptor, name, child))
                descriptor = child
            self.fd = descriptor
            self.identity = _identity(os.fstat(descriptor))
            if expected is not None and tuple(expected) != self.identity:
                raise IngestionError("ROOT_IDENTITY_CHANGED")
            # Descriptor identities also catch aliases of private ancestors.
            private_ids = set()
            for ancestor in (private, *private.parents):
                metadata = ancestor.stat(follow_symlinks=False)
                private_ids.add(_identity(metadata))
            if self.identity in private_ids:
                raise IngestionError("PRIVATE_ROOT_OVERLAP")
            private_id = _identity(private.stat(follow_symlinks=False))
            if any(_identity(os.fstat(fd)) == private_id for fd in self._fds):
                raise IngestionError("PRIVATE_ROOT_OVERLAP")
            self.validate()
        except BaseException:
            self.close()
            raise

    def close(self):
        while self._fds:
            os.close(self._fds.pop())

    def validate(self):
        for parent, name, child in self._bindings:
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISDIR(named.st_mode) or _identity(named) != _identity(os.fstat(child)):
                raise IngestionError("ROOT_IDENTITY_CHANGED")

    @contextmanager
    def directory(self, parts):
        self.validate()
        descriptor = os.dup(self.fd)
        try:
            for name in parts:
                if not _component(name):
                    raise IngestionError("RELATIVE_PATH_REJECTED")
                before = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                if not stat.S_ISDIR(before.st_mode) or before.st_dev != self.identity[0]:
                    raise IngestionError("DIRECTORY_REJECTED")
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                dir_fd=descriptor)
                try:
                    if _identity(before) != _identity(os.fstat(child)):
                        raise IngestionError("DIRECTORY_CHANGED")
                except BaseException:
                    os.close(child)
                    raise
                os.close(descriptor)
                descriptor = child
            yield descriptor
        finally:
            os.close(descriptor)

    def inspect(self, parts):
        with self.directory(parts[:-1]) as parent:
            return os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)

    def validate_file(self, parts, descriptor):
        named = self.inspect(parts)
        actual = os.fstat(descriptor)
        if _stamp(named) != _stamp(actual):
            raise IngestionError("FILE_IDENTITY_CHANGED")
        if (not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1
                or actual.st_dev != self.identity[0]):
            raise IngestionError("FILE_TYPE_REJECTED")
        if actual.st_size > FILE_BYTES:
            raise IngestionError("FILE_SIZE_LIMIT")
        return actual

    @contextmanager
    def file(self, parts):
        with self.directory(parts[:-1]) as parent:
            before = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or before.st_dev != self.identity[0]):
                raise IngestionError("FILE_TYPE_REJECTED")
            if before.st_size > FILE_BYTES:
                raise IngestionError("FILE_SIZE_LIMIT")
            descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 dir_fd=parent)
        try:
            if _stamp(before) != _stamp(os.fstat(descriptor)):
                raise IngestionError("FILE_IDENTITY_CHANGED")
            self.validate_file(parts, descriptor)
            yield descriptor
        finally:
            os.close(descriptor)

    def walk(self, parts=()):
        # Iterators survive cycle pauses, avoiding repeated scans of a hostile
        # directory prefix. No listdir, sorting or complete-tree materialization.
        with self.directory(parts) as descriptor, os.scandir(descriptor) as iterator:
            for entry in iterator:
                child = (*parts, entry.name)
                yield child
                if not _component(entry.name) or len(child) >= FILESYSTEM_DEPTH:
                    continue
                metadata = os.stat(entry.name, dir_fd=descriptor, follow_symlinks=False)
                if stat.S_ISDIR(metadata.st_mode) and metadata.st_dev == self.identity[0]:
                    yield from self.walk(child)


class ReadBudget:
    """One process-wide sliding window, charged for every returned source byte."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.last_start = None
        self.last_time = 0.0
        self.reads = deque()
        self.minute_bytes = 0
        self.cycle_bytes = 0

    def now(self):
        self.last_time = max(self.last_time, float(self.clock()))
        while self.reads and self.last_time - self.reads[0][0] >= 60:
            _, count = self.reads.popleft()
            self.minute_bytes -= count
        return self.last_time

    def start(self):
        now = self.now()
        if self.last_start is not None and now - self.last_start < POLL_SECONDS:
            raise IngestionError("POLL_INTERVAL")
        if self.minute_bytes >= BYTES_PER_MINUTE:
            raise IngestionError("MINUTE_BYTE_LIMIT")
        self.last_start = now
        self.cycle_bytes = 0

    def remaining(self):
        self.now()
        return min(BYTES_PER_CYCLE - self.cycle_bytes,
                   BYTES_PER_MINUTE - self.minute_bytes)

    def pread(self, root, parts, descriptor, size, offset):
        if size > self.remaining():
            raise IngestionError("BYTE_BUDGET_PAUSE")
        root.validate_file(parts, descriptor)
        raw = os.pread(descriptor, size, offset)
        now = self.now()
        self.reads.append((now, len(raw)))
        self.minute_bytes += len(raw)
        self.cycle_bytes += len(raw)
        return raw


_PROCESS_BUDGET = ReadBudget()


@dataclass(frozen=True, slots=True)
class SourceBytes:
    source_id: str
    source_alias: str
    source_family: str
    relative_path: str
    device: int
    inode: int
    file_length: int
    offset: int
    content: bytes
    sha256: str
    observed_at: str
    mtime_ns: int
    ctime_ns: int
    coherence: str
    format_hint: str
    diagnostics: tuple[str, ...]

    @property
    def length(self):
        return len(self.content)

    def metadata(self):
        return {"source_id": self.source_id, "relative_path": self.relative_path,
                "device": self.device, "inode": self.inode,
                "file_length": self.file_length, "offset": self.offset,
                "length": self.length, "sha256": self.sha256,
                "mtime_ns": self.mtime_ns, "ctime_ns": self.ctime_ns,
                "coherence": self.coherence, "format_hint": self.format_hint,
                "diagnostics": list(self.diagnostics)}


class _Scan:
    def __init__(self, source, private_root):
        self.root = SourceRoot(source["path"], private_root, source["identity"])
        self.iterator = self.root.walk()
        self.retry = deque()

    def close(self):
        try:
            self.iterator.close()
        finally:
            self.root.close()


class SafeIngestion:
    """Internal service behind the existing authenticated HTTP boundary.

    The host must retain exact Host/Origin checks before calling these methods.
    Methods independently revalidate the installation-local session and CSRF.
    Observer bootstrap is a separate, explicitly authorized migration.
    """

    def __init__(self, store, security):
        if Path(store.private_root) != Path(security.private_root):
            raise ValueError("installation boundary mismatch")
        self.store = store
        self.security = security
        self._scans = {}
        self._mutex = Lock()

    def close(self):
        with self._mutex:
            for scan in self._scans.values():
                scan.close()
            self._scans.clear()

    def _authenticate(self, token, csrf):
        try:
            return self.security.authenticate(token, csrf, mutation=True)
        except Exception:
            self.security.reject("authentication_required")
            raise

    def _audit_rejection(self, event_type, code):
        with self.store.transaction() as transaction:
            transaction.audit(uuid4().hex, event_type, {"reason_code": code.lower()})

    def register(self, token, csrf, *, path, alias, family):
        self._authenticate(token, csrf)
        try:
            if (family not in FAMILIES or not isinstance(alias, str)
                    or not 1 <= len(alias) <= 80 or any(ord(c) < 32 for c in alias)):
                raise IngestionError("SOURCE_CONFIGURATION_REJECTED")
            # Validate Observer availability before any source open. Never migrate.
            with closing(self.store._connect(query_only=True)):
                pass
            with closing(SourceRoot(path, self.store.private_root)) as root:
                identity = list(root.identity)
                source_id = str(uuid4())
                document = {"source_id": source_id, "alias": alias, "path": path,
                            "identity": identity, "family": family,
                            "policy_id": POLICY_ID, "policy_version": POLICY_VERSION,
                            "registered_at": datetime.now(timezone.utc).isoformat(),
                            "state": "REGISTERED"}
                with self.store.transaction() as transaction:
                    root.validate()
                    transaction.put("source", source_id, document)
                    transaction.audit(uuid4().hex, "root_registered", {"source_id": source_id})
            return {key: document[key] for key in ("source_id", "alias", "family",
                                                    "policy_id", "policy_version", "state")}
        except (IngestionError, OSError) as error:
            code = error.code if isinstance(error, IngestionError) else "ROOT_UNAVAILABLE"
            self._audit_rejection("root_rejected", code)
            raise IngestionError(code) from None

    def sources(self, token, csrf, *, after=""):
        self._authenticate(token, csrf)
        if after:
            after = str(UUID(after))
        with closing(self.store._connect(query_only=True)) as connection:
            rows = connection.execute(
                "SELECT h.entity_id FROM observer_heads h WHERE h.kind='source' "
                "AND h.entity_id>? ORDER BY h.entity_id LIMIT 100", (after,)).fetchall()
        items = []
        for row in rows:
            document = self.store.get("source", row[0])["document"]
            items.append({key: document[key] for key in ("source_id", "alias", "family",
                                                         "policy_id", "policy_version", "state")})
        return {"items": items, "next_after": rows[-1][0] if rows else None}

    def _read(self, scan, source, parts, cursor, allowance):
        root = scan.root
        relative = "/".join(parts)
        kind = _file_kind(parts, source["family"])
        diagnostics = []
        with root.file(parts) as descriptor:
            before = os.fstat(descriptor)
            if kind == "incident_receipt_bytes" and before.st_size > _INCIDENT_MAX_BYTES:
                raise IngestionError("FILE_SIZE_LIMIT")
            stamp = _stamp(before)
            start = 0
            if cursor:
                if cursor["stamp"] == stamp and (cursor["offset"] == before.st_size
                                                  or cursor.get("awaiting_append")):
                    codes = ["INCOMPLETE_LINE"] if cursor.get("awaiting_append") else []
                    return [], cursor, codes, False
                if kind == "jsonl":
                    if cursor["stamp"][:2] != stamp[:2]:
                        diagnostics.append("DISCONTINUITY_ROTATED")
                    elif before.st_size < cursor["stamp"][2]:
                        diagnostics.append("DISCONTINUITY_TRUNCATED")
                    elif before.st_size == cursor["stamp"][2] and cursor["stamp"] != stamp:
                        diagnostics.append("DISCONTINUITY_REWRITTEN")
                    else:
                        # An unchanged quota-limited file resumes just like an
                        # append, including verification of the consumed anchor.
                        start = cursor["offset"]
                        anchor_length = cursor.get("anchor_length", 0)
                        if anchor_length:
                            anchor = _PROCESS_BUDGET.pread(root, parts, descriptor,
                                                          anchor_length, start - anchor_length)
                            if hashlib.sha256(anchor).hexdigest() != cursor["anchor_sha256"]:
                                diagnostics.append("DISCONTINUITY_REWRITTEN")
                                start = 0
            wanted = before.st_size - start
            remaining = _PROCESS_BUDGET.remaining()
            if kind != "jsonl" and wanted > remaining:
                raise IngestionError("BYTE_BUDGET_PAUSE")
            wanted = min(wanted, remaining)
            if before.st_size > start and wanted == 0:
                raise IngestionError("BYTE_BUDGET_PAUSE")
            chunks = []
            position = start
            while position < start + wanted:
                size = min(65536, start + wanted - position)
                raw = _PROCESS_BUDGET.pread(root, parts, descriptor, size, position)
                if len(raw) != size:
                    raise IngestionError("INCOHERENT_READ")
                chunks.append(raw)
                position += len(raw)
            raw = b"".join(chunks)
            if _stamp(root.validate_file(parts, descriptor)) != stamp:
                raise IngestionError("INCOHERENT_READ")
        frames = []
        consumed = 0
        awaiting_append = False
        if kind == "jsonl":
            while consumed < len(raw) and len(frames) < allowance:
                end = raw.find(b"\n", consumed)
                if end < 0:
                    if start + len(raw) == before.st_size:
                        awaiting_append = True
                        diagnostics.append("LINE_SIZE_LIMIT" if len(raw) - consumed > LINE_BYTES
                                           else "INCOMPLETE_LINE")
                    break
                end += 1
                frames.append((start + consumed, raw[consumed:end]))
                consumed = end
        else:
            frames.append((0, raw))
            consumed = len(raw)
        observed_at = datetime.now(timezone.utc).isoformat()
        records = []
        for offset, frame in frames:
            try:
                if kind in _OPAQUE_WHOLE_FILE_KINDS:
                    # Opaque whole files: parsing is an unchanged library
                    # consumer's responsibility, never source-opening authority.
                    pass
                elif kind == "evidence_text":
                    frame.decode("utf-8", errors="strict")
                else:
                    strict_object(frame, maximum=LINE_BYTES if kind == "jsonl" else FILE_BYTES)
            except (DecodeError, UnicodeError) as error:
                code = error.code if isinstance(error, DecodeError) else "PARSE_ERROR"
                diagnostics.append("LINE_SIZE_LIMIT" if kind == "jsonl" and code == "SIZE_LIMIT" else code)
                continue
            records.append(SourceBytes(
                source["source_id"], source["alias"], source["family"], relative,
                before.st_dev, before.st_ino, before.st_size, offset, frame,
                hashlib.sha256(frame).hexdigest(), observed_at, before.st_mtime_ns,
                before.st_ctime_ns, "COHERENT", kind, tuple(dict.fromkeys(diagnostics))))
        next_cursor = {"stamp": stamp, "offset": start + consumed,
                       "awaiting_append": awaiting_append, "anchor_length": 0,
                       "anchor_sha256": None}
        if consumed:
            length = min(consumed, 64)
            next_cursor.update(anchor_length=length,
                               anchor_sha256=hashlib.sha256(raw[consumed-length:consumed]).hexdigest())
        elif cursor and start == cursor["offset"]:
            next_cursor.update(anchor_length=cursor.get("anchor_length", 0),
                               anchor_sha256=cursor.get("anchor_sha256"))
        pending = next_cursor["offset"] < before.st_size and not awaiting_append
        return records, next_cursor, list(dict.fromkeys(diagnostics)), pending

    def cycle(self, token, csrf, source_id, *, consume):
        """Atomically deliver validated bytes and advance their private cursors.

        consume(transaction, tuple_of_SourceBytes) is trusted application code.
        It must persist canonical observations within that transaction and must
        not retain it. It is never supplied by an HTTP request or source document.
        """
        self._authenticate(token, csrf)
        source_id = str(UUID(source_id))
        if not callable(consume):
            raise TypeError("trusted transactional consumer required")
        result = {"state": "UNKNOWN", "source_id": source_id, "bytes_read": 0,
                  "entries_examined": 0, "files_examined": 0, "records_delivered": 0,
                  "pending": False, "diagnostics": []}
        if not _PROCESS_LOCK.acquire(blocking=False):
            result.update(state="PAUSED", pending=True, diagnostics=[{"code": "INGESTION_BUSY"}])
            return result
        started = False
        try:
            try:
                _PROCESS_BUDGET.start()
                started = True
            except IngestionError as error:
                result.update(state="PAUSED", pending=True, diagnostics=[{"code": error.code}])
                return result
            with self._mutex:
                row = self.store.get("source", source_id)
                if row is None:
                    raise IngestionError("SOURCE_NOT_REGISTERED")
                source = row["document"]
                if (source["policy_id"], source["policy_version"]) != (POLICY_ID, POLICY_VERSION):
                    raise IngestionError("SOURCE_POLICY_UNSUPPORTED")
                if source_id not in self._scans:
                    self._scans[source_id] = _Scan(source, self.store.private_root)
                    result["diagnostics"].append({"code": "SCAN_RESTARTED"})
                scan = self._scans[source_id]
                records = []
                exhausted = False
                with self.store.transaction() as transaction:
                    while (result["entries_examined"] < ENTRIES_PER_CYCLE
                           and result["files_examined"] < FILES_PER_CYCLE
                           and len(records) < RECORDS_PER_CYCLE):
                        try:
                            parts = scan.retry.popleft() if scan.retry else next(scan.iterator)
                        except StopIteration:
                            exhausted = True
                            break
                        result["entries_examined"] += 1
                        try:
                            relative = "/".join(parts)
                            relative_parts(relative)
                            metadata = scan.root.inspect(parts)
                            if stat.S_ISDIR(metadata.st_mode):
                                if len(parts) == FILESYSTEM_DEPTH:
                                    result["diagnostics"].append({"code": "FILESYSTEM_DEPTH_LIMIT"})
                                continue
                            result["files_examined"] += 1
                            key = _digest([source_id, relative])
                            prior = self.store.get("cursor", key)
                            cursor = prior["document"] if prior else None
                            batch, next_cursor, codes, retry = self._read(
                                scan, source, parts, cursor, RECORDS_PER_CYCLE - len(records))
                            records.extend(batch)
                            transaction.put("cursor", key, next_cursor)
                            for record in batch:
                                metadata = record.metadata()
                                observation_id = _digest([source_id, relative, record.offset,
                                                          record.sha256, record.device, record.inode])
                                transaction.put("observation", observation_id, metadata)
                            for code in codes:
                                result["diagnostics"].append({"code": code, "reference": relative})
                                if code in {"PARSE_ERROR", "JSON_DEPTH_LIMIT", "LINE_SIZE_LIMIT"}:
                                    transaction.audit(_digest(["parse", key, next_cursor, code]),
                                                      "parse_error", {"source_id": source_id,
                                                                      "reason_code": code.lower()})
                            if retry:
                                scan.retry.appendleft(parts)
                                result["pending"] = True
                                break
                        except (IngestionError, OSError) as error:
                            code = error.code if isinstance(error, IngestionError) else "SOURCE_ENTRY_UNAVAILABLE"
                            # Invalid names count against the file quota as well;
                            # no rejected path or OS exception text is disclosed.
                            if code == "RELATIVE_PATH_REJECTED":
                                result["files_examined"] += 1
                            result["diagnostics"].append({"code": code})
                            if code in {"BYTE_BUDGET_PAUSE", "INCOHERENT_READ", "FILE_IDENTITY_CHANGED"}:
                                scan.retry.appendleft(parts)
                                result["pending"] = True
                                break
                            if code == "ROOT_IDENTITY_CHANGED":
                                raise
                    scan.root.validate()
                    consume(transaction, tuple(records))
                    scan.root.validate()
                    result["records_delivered"] = len(records)
                    result["pending"] = result["pending"] or not exhausted
                    if not exhausted:
                        result["diagnostics"].append({"code": "WORK_PENDING"})
                    transaction.audit(uuid4().hex, "ingestion", {
                        "source_id": source_id, "count": len(records),
                        "bytes_read": _PROCESS_BUDGET.cycle_bytes,
                        "outcome": "pending" if result["pending"] else "observed"}, actor="lab")
                if exhausted:
                    scan.close()
                    del self._scans[source_id]
                result["state"] = "OBSERVED" if records else "UNKNOWN"
                if result["pending"] and not records:
                    result["state"] = "PAUSED"
                return result
        except (IngestionError, OSError) as error:
            scan = self._scans.pop(source_id, None)
            if scan:
                scan.close()
            code = error.code if isinstance(error, IngestionError) else "SOURCE_UNAVAILABLE"
            result.update(state="UNKNOWN", pending=True, records_delivered=0)
            result["diagnostics"].append({"code": code})
            self._audit_rejection("ingestion", code)
            return result
        except BaseException:
            scan = self._scans.pop(source_id, None)
            if scan:
                scan.close()
            raise
        finally:
            if started:
                result["bytes_read"] = _PROCESS_BUDGET.cycle_bytes
            _PROCESS_LOCK.release()


def evidence_matches(record, expected_sha256):
    """Pure comparison for evidence already read through the bounded ingestor."""
    return (isinstance(record, SourceBytes) and record.coherence == "COHERENT"
            and isinstance(expected_sha256, str) and _HASH.fullmatch(expected_sha256) is not None
            and record.sha256 == expected_sha256
            and hashlib.sha256(record.content).hexdigest() == expected_sha256)
