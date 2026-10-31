"""Separately versioned Observer persistence beneath the private XDG root.

Foundation remains the owner of its existing four tables. Import, construction,
preflight and reopening do not migrate either database. Authentication belongs to
the local host; this internal store requires explicit migration authorization and
provides transaction-scoped primitives to authorized domain services.
"""

from __future__ import annotations

from contextlib import closing, contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from threading import RLock
from uuid import UUID, uuid5

from .config import DEFAULT_CONFIG
from .private_recovery import canonical_bytes, create_backup, foundation_projection
from .state import PrivateStateBoundaryError, PrivateStateStore


SCHEMA_VERSION = 1
POLICY_ID = "observer-private-state"
POLICY_VERSION = "1"
KINDS = frozenset({"source", "observation", "execution", "test", "metric", "model",
                   "cursor", "comparison", "report", "policy"})
EVENT_TYPES = frozenset({"startup", "shutdown", "root_registered", "root_rejected",
                         "ingestion", "parse_error", "comparison", "export",
                         "private_change", "authorization", "authorization_rejected",
                         "capability_forbidden", "migration_applied"})
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_LOCK = RLock()
_GENESIS = "0" * 64
_SCHEMA = (
    "CREATE TABLE observer_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE observer_audit (sequence INTEGER PRIMARY KEY CHECK(sequence > 0), "
    "event_key TEXT NOT NULL UNIQUE, event_type TEXT NOT NULL, actor TEXT NOT NULL, "
    "occurred_at TEXT NOT NULL, payload_json TEXT NOT NULL, previous_hash TEXT NOT NULL, "
    "event_hash TEXT NOT NULL UNIQUE)",
    "CREATE TABLE observer_revisions (kind TEXT NOT NULL, entity_id TEXT NOT NULL, "
    "revision INTEGER NOT NULL CHECK(revision > 0), content_sha256 TEXT NOT NULL, "
    "content_json TEXT NOT NULL, audit_sequence INTEGER NOT NULL REFERENCES observer_audit(sequence), "
    "PRIMARY KEY(kind, entity_id, revision), UNIQUE(kind, entity_id, content_sha256))",
    "CREATE TABLE observer_heads (kind TEXT NOT NULL, entity_id TEXT NOT NULL, "
    "revision INTEGER NOT NULL, PRIMARY KEY(kind, entity_id), "
    "FOREIGN KEY(kind, entity_id, revision) REFERENCES observer_revisions(kind, entity_id, revision))",
    "CREATE TABLE observer_migrations (migration_id TEXT PRIMARY KEY, plan_identity TEXT NOT NULL, "
    "from_version INTEGER NOT NULL, to_version INTEGER NOT NULL, backup_id TEXT NOT NULL, "
    "audit_sequence INTEGER NOT NULL REFERENCES observer_audit(sequence))",
    "CREATE TRIGGER observer_audit_no_update BEFORE UPDATE ON observer_audit "
    "BEGIN SELECT RAISE(ABORT, 'append_only_audit'); END",
    "CREATE TRIGGER observer_audit_no_delete BEFORE DELETE ON observer_audit "
    "BEGIN SELECT RAISE(ABORT, 'append_only_audit'); END",
    "CREATE TRIGGER observer_revisions_no_update BEFORE UPDATE ON observer_revisions "
    "BEGIN SELECT RAISE(ABORT, 'immutable_revision'); END",
    "CREATE TRIGGER observer_revisions_no_delete BEFORE DELETE ON observer_revisions "
    "BEGIN SELECT RAISE(ABORT, 'immutable_revision'); END",
    "CREATE TRIGGER observer_migrations_no_update BEFORE UPDATE ON observer_migrations "
    "BEGIN SELECT RAISE(ABORT, 'immutable_migration'); END",
    "CREATE TRIGGER observer_migrations_no_delete BEFORE DELETE ON observer_migrations "
    "BEGIN SELECT RAISE(ABORT, 'immutable_migration'); END",
)
SCHEMA_IDENTITY = hashlib.sha256(canonical_bytes(_SCHEMA)).hexdigest()


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _identifier(value: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise ValueError("invalid internal identity")
    return value


def execution_identity(source_id: str, adapter_id: str, native_execution_id: str) -> str:
    """Length-delimited canonical components avoid ambiguous concatenation."""
    source = str(UUID(source_id))
    if any(not isinstance(value, str) or not value or len(value) > 1024
           for value in (adapter_id, native_execution_id)):
        raise ValueError("execution identity components required")
    return str(uuid5(UUID(source), canonical_bytes(
        [adapter_id, native_execution_id]).decode("utf-8")))


def _document(value: dict) -> str:
    if not isinstance(value, dict):
        raise ValueError("canonical document must be an object")
    pending = [(value, 1)]
    visited = 0
    while pending:
        item, depth = pending.pop()
        visited += 1
        if visited > 100000 or depth > 20:
            raise ValueError("canonical document complexity exceeded")
        if isinstance(item, dict):
            if any(not isinstance(key, str) for key in item):
                raise ValueError("canonical keys must be strings")
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
        elif item is not None and type(item) not in (str, int, float, bool):
            raise ValueError("non-JSON canonical value")
    raw = canonical_bytes(value)
    if len(raw) > 1048576:
        raise ValueError("canonical document size exceeded")
    return raw.decode("utf-8")


def _audit_payload(payload: dict) -> str:
    if not isinstance(payload, dict):
        raise ValueError("minimal audit payload required")
    identities = {"entity_id", "source_id", "comparison_id", "report_id"}
    hashes = {"content_sha256", "plan_identity", "snapshot_sha256"}
    codes = {"reason_code", "kind", "outcome"}
    counts = {"count", "revision", "from_version", "to_version", "bytes_read"}
    if not set(payload) <= identities | hashes | codes | counts:
        raise ValueError("audit payload field not permitted")
    for key, value in payload.items():
        if key in identities:
            _identifier(value)
        elif key in hashes:
            if not isinstance(value, str) or not _HASH.fullmatch(value):
                raise ValueError("invalid audit digest")
        elif key in codes:
            if not isinstance(value, str) or not _CODE.fullmatch(value):
                raise ValueError("audit value must be a bounded code")
        elif type(value) is not int or not 0 <= value <= 2**63 - 1:
            raise ValueError("invalid audit count")
    return canonical_bytes(payload).decode("utf-8")


def _append_audit(connection, event_key, event_type, payload, actor="operator") -> dict:
    _identifier(event_key)
    if event_type not in EVENT_TYPES or actor not in {"operator", "lab"}:
        raise ValueError("unrecognized audit event or actor")
    payload_json = _audit_payload(payload)
    old = connection.execute("SELECT * FROM observer_audit WHERE event_key = ?",
                             (event_key,)).fetchone()
    if old is not None:
        if (old["event_type"], old["actor"], old["payload_json"]) != (
                event_type, actor, payload_json):
            raise ValueError("audit idempotency conflict")
        return dict(old)
    last = connection.execute("SELECT sequence, event_hash FROM observer_audit "
                              "ORDER BY sequence DESC LIMIT 1").fetchone()
    event = {"sequence": last[0] + 1 if last else 1, "event_key": event_key,
             "event_type": event_type, "actor": actor, "occurred_at": _timestamp(),
             "payload_json": payload_json, "previous_hash": last[1] if last else _GENESIS}
    event["event_hash"] = hashlib.sha256(canonical_bytes(event)).hexdigest()
    connection.execute("INSERT INTO observer_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       tuple(event[key] for key in ("sequence", "event_key", "event_type",
                             "actor", "occurred_at", "payload_json", "previous_hash", "event_hash")))
    return event


class ObserverTransaction:
    """An internal capability valid only inside ObserverStateStore.transaction."""

    def __init__(self, connection):
        self._connection = connection
        self._active = True

    def _require_active(self):
        if not self._active:
            raise RuntimeError("transaction capability expired")

    def audit(self, event_key: str, event_type: str, payload: dict, *, actor="operator") -> dict:
        self._require_active()
        return _append_audit(self._connection, event_key, event_type, payload, actor)

    def put(self, kind: str, entity_id: str, document: dict) -> dict:
        """Store a canonical projection, never a complete source log.

        Canonical validation/redaction remains the producing domain service's
        responsibility. Replays retain their revision and never rewind the head.
        """
        self._require_active()
        if kind not in KINDS:
            raise ValueError("unrecognized canonical entity kind")
        _identifier(entity_id)
        content = _document(document)
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        old = self._connection.execute(
            "SELECT revision FROM observer_revisions WHERE kind=? AND entity_id=? AND content_sha256=?",
            (kind, entity_id, digest)).fetchone()
        if old:
            return {"entity_id": entity_id, "revision": old[0],
                    "content_sha256": digest, "changed": False}
        row = self._connection.execute(
            "SELECT revision FROM observer_heads WHERE kind=? AND entity_id=?",
            (kind, entity_id)).fetchone()
        revision = row[0] + 1 if row else 1
        key = hashlib.sha256(canonical_bytes([kind, entity_id, digest])).hexdigest()
        event = self.audit(key, "private_change", {"kind": kind, "entity_id": entity_id,
                           "revision": revision, "content_sha256": digest}, actor="lab")
        self._connection.execute("INSERT INTO observer_revisions VALUES (?, ?, ?, ?, ?, ?)",
                                 (kind, entity_id, revision, digest, content, event["sequence"]))
        self._connection.execute("INSERT INTO observer_heads VALUES (?, ?, ?) "
                                 "ON CONFLICT(kind, entity_id) DO UPDATE SET revision=excluded.revision",
                                 (kind, entity_id, revision))
        return {"entity_id": entity_id, "revision": revision,
                "content_sha256": digest, "changed": True}


class ObserverStateStore:
    schema_version = SCHEMA_VERSION

    def __init__(self, private_root: Path | None = None):
        root = DEFAULT_CONFIG.state_path().parent if private_root is None else Path(private_root)
        if not root.is_absolute() or ".." in root.parts or root == Path("/"):
            raise PrivateStateBoundaryError("absolute private application root required")
        package_root = Path(__file__).resolve().parent
        if root.is_relative_to(package_root) or package_root.is_relative_to(root):
            raise PrivateStateBoundaryError("private state overlaps installed code")
        self.private_root = root
        self.database_path = root / "observer-state.sqlite3"
        self.foundation = PrivateStateStore(root / "private-state.sqlite3")
        self._boundary = PrivateStateStore(self.database_path)

    @contextmanager
    def _maintenance(self):
        # Foundation must already exist. This prevents construction/migration from
        # creating a replacement Foundation installation by accident.
        with _LOCK:
            self.foundation._validate_private_storage(create_database=False)
            path = self.private_root / "observer-maintenance.lock"
            descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 0o600)
            try:
                metadata = os.fstat(descriptor)
                if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                        or metadata.st_uid != os.geteuid()
                        or stat.S_IMODE(metadata.st_mode) != 0o600):
                    raise PrivateStateBoundaryError("unsafe private maintenance lock")
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    yield
                finally:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)

    def _connect(self, *, query_only=False, validate_schema=True):
        self._boundary._validate_private_storage(create_database=False)
        connection = sqlite3.connect(self.database_path, timeout=5.0)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            if query_only:
                connection.execute("PRAGMA query_only=ON")
            if validate_schema:
                self._validate_schema(connection)
            return connection
        except BaseException:
            connection.close()
            raise

    @staticmethod
    def _validate_schema(connection):
        actual = {row[0] for row in connection.execute(
            "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'")}
        if actual != set(_SCHEMA):
            raise PrivateStateBoundaryError("unrecognized Observer schema definition")
        metadata = dict(connection.execute("SELECT key,value FROM observer_metadata"))
        if metadata != {"product_name": "SynapSyS-Lab", "observer_schema_version": "1",
                        "schema_identity": SCHEMA_IDENTITY, "policy_version": POLICY_VERSION}:
            raise PrivateStateBoundaryError("unsupported Observer schema metadata")

    def _exists(self):
        try:
            metadata = self.database_path.lstat()
        except FileNotFoundError:
            return False
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600):
            raise PrivateStateBoundaryError("unsafe Observer database")
        # A rolled-back bootstrap may leave its empty, private database file.
        return metadata.st_size != 0

    def preflight(self) -> dict:
        with closing(self.foundation._connect(query_only=True)) as connection:
            connection.execute("BEGIN")
            foundation_hash = hashlib.sha256(canonical_bytes(
                foundation_projection(connection))).hexdigest()
            connection.rollback()
        if self._exists():
            with closing(self._connect(query_only=True)):
                pass
            return {"outcome": "already_initialized", "schema_version": 1,
                    "migration_required": False}
        plan = {"migration_id": "observer-bootstrap-v1", "from_version": 0,
                "to_version": 1, "schema_identity": SCHEMA_IDENTITY,
                "foundation_snapshot_sha256": foundation_hash}
        return {"outcome": "ready", "migration_required": True, "plan": plan,
                "plan_identity": hashlib.sha256(canonical_bytes(plan)).hexdigest()}

    def initialize(self, *, authorized: bool = False, plan_identity: str | None = None) -> dict:
        if self._exists():
            return self.preflight()
        if authorized is not True:
            raise PermissionError("explicit Observer migration authorization required")
        with self._maintenance():
            reviewed = self.preflight()
            if reviewed["outcome"] == "already_initialized":
                return reviewed
            if plan_identity != reviewed["plan_identity"]:
                raise ValueError("reviewed migration identity missing or stale")
            backup = create_backup(self.foundation)
            if backup["snapshot_sha256"]["foundation"] != reviewed["plan"]["foundation_snapshot_sha256"]:
                raise ValueError("Foundation changed; repeat migration preflight")
            self._boundary._validate_private_storage(create_database=True)
            with closing(self._connect(validate_schema=False)) as connection:
                try:
                    connection.execute("BEGIN IMMEDIATE")
                    if connection.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                        raise PrivateStateBoundaryError("bootstrap target is not empty")
                    for statement in _SCHEMA:
                        connection.execute(statement)
                    connection.executemany("INSERT INTO observer_metadata VALUES (?, ?)", (
                        ("product_name", "SynapSyS-Lab"), ("observer_schema_version", "1"),
                        ("schema_identity", SCHEMA_IDENTITY), ("policy_version", POLICY_VERSION)))
                    event = _append_audit(connection, "observer-bootstrap-v1", "migration_applied",
                                          {"plan_identity": plan_identity, "from_version": 0,
                                           "to_version": 1})
                    connection.execute("INSERT INTO observer_migrations VALUES (?, ?, 0, 1, ?, ?)",
                                       ("observer-bootstrap-v1", plan_identity,
                                        backup["backup_id"], event["sequence"]))
                    connection.commit()
                except BaseException:
                    connection.rollback()
                    raise
            return {"outcome": "initialized", "schema_version": 1,
                    "backup_id": backup["backup_id"], "package_installed": False}

    @contextmanager
    def transaction(self):
        with self._maintenance(), closing(self._connect()) as connection:
            transaction = ObserverTransaction(connection)
            try:
                connection.execute("BEGIN IMMEDIATE")
                yield transaction
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
            finally:
                transaction._active = False

    @staticmethod
    def _snapshot_connection(connection):
        tables = {"metadata": ("observer_metadata", "key"),
                  "audit": ("observer_audit", "sequence"),
                  "revisions": ("observer_revisions", "kind, entity_id, revision"),
                  "heads": ("observer_heads", "kind, entity_id"),
                  "migrations": ("observer_migrations", "migration_id")}
        return {key: [dict(row) for row in connection.execute(
            f"SELECT * FROM {table} ORDER BY {ordering}")]
            for key, (table, ordering) in tables.items()}

    def snapshot(self) -> dict:
        """Complete deterministic internal projection for recovery and verification.

        Browser-facing services must use bounded queries instead of exporting this
        entire history. Each read uses one SQLite snapshot across all tables.
        """
        with closing(self._connect(query_only=True)) as connection:
            try:
                connection.execute("BEGIN")
                return self._snapshot_connection(connection)
            finally:
                connection.rollback()

    def get(self, kind: str, entity_id: str, revision: int | None = None):
        if kind not in KINDS:
            raise ValueError("unrecognized entity kind")
        _identifier(entity_id)
        if revision is not None and (type(revision) is not int or revision < 1):
            raise ValueError("invalid revision")
        with closing(self._connect(query_only=True)) as connection:
            if revision is None:
                row = connection.execute(
                    "SELECT r.* FROM observer_revisions r JOIN observer_heads h "
                    "USING(kind, entity_id, revision) WHERE r.kind=? AND r.entity_id=?",
                    (kind, entity_id)).fetchone()
            else:
                row = connection.execute("SELECT * FROM observer_revisions "
                                         "WHERE kind=? AND entity_id=? AND revision=?",
                                         (kind, entity_id, revision)).fetchone()
            if row is None:
                return None
            result = dict(row)
            result["document"] = json.loads(result.pop("content_json"))
            return result

    def audit_page(self, *, after: int = 0, limit: int = 100) -> list[dict]:
        if type(after) is not int or after < 0 or type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid audit page")
        with closing(self._connect(query_only=True)) as connection:
            return [dict(row) for row in connection.execute(
                "SELECT * FROM observer_audit WHERE sequence>? ORDER BY sequence LIMIT ?",
                (after, limit))]

    def verify_integrity(self) -> bool:
        snapshot = self.snapshot()
        previous = _GENESIS
        events = {}
        for sequence, row in enumerate(snapshot["audit"], 1):
            body = {key: value for key, value in row.items() if key != "event_hash"}
            if (row["sequence"] != sequence or row["previous_hash"] != previous
                    or hashlib.sha256(canonical_bytes(body)).hexdigest() != row["event_hash"]):
                raise PrivateStateBoundaryError("audit chain mismatch")
            previous = row["event_hash"]
            events[sequence] = row
        latest = {}
        for row in snapshot["revisions"]:
            identity = (row["kind"], row["entity_id"])
            digest = hashlib.sha256(row["content_json"].encode("utf-8")).hexdigest()
            if (digest != row["content_sha256"] or row["audit_sequence"] not in events
                    or row["revision"] != latest.get(identity, 0) + 1):
                raise PrivateStateBoundaryError("revision integrity mismatch")
            payload = json.loads(events[row["audit_sequence"]]["payload_json"])
            if payload != {"kind": row["kind"], "entity_id": row["entity_id"],
                           "content_sha256": digest, "revision": row["revision"]}:
                raise PrivateStateBoundaryError("revision audit linkage mismatch")
            latest[identity] = row["revision"]
        if latest != {(row["kind"], row["entity_id"]): row["revision"] for row in snapshot["heads"]}:
            raise PrivateStateBoundaryError("head integrity mismatch")
        for row in snapshot["migrations"]:
            event = events.get(row["audit_sequence"])
            if (event is None or event["event_type"] != "migration_applied"
                    or json.loads(event["payload_json"]).get("plan_identity") != row["plan_identity"]):
                raise PrivateStateBoundaryError("migration audit linkage mismatch")
        return True

    def backup(self, *, authorized: bool = False) -> dict:
        if authorized is not True:
            raise PermissionError("explicit private backup authorization required")
        with self._maintenance():
            self.verify_integrity()
            return create_backup(self.foundation, self)
