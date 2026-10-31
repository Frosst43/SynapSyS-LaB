"""Consistent private SQLite backups and non-destructive recovery preparation.

This module never installs software or replaces live state. Callers are trusted
local services; none of these arguments constitutes a browser filesystem API.
"""

from __future__ import annotations

from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from uuid import uuid4

from .state import PrivateStateBoundaryError, PrivateStateStore


_BACKUP_ID = re.compile(r"[0-9a-f]{32}\Z")
_FILES = frozenset({"private-state.sqlite3", "observer-state.sqlite3"})


def canonical_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def private_directory(path: Path) -> Path:
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or path == Path("/"):
        raise PrivateStateBoundaryError("invalid private directory")
    for component in reversed((path, *path.parents)):
        if component.is_symlink():
            raise PrivateStateBoundaryError("private directory traverses a symlink")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = path.stat(follow_symlinks=False)
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) != 0o700):
        raise PrivateStateBoundaryError("private directory must be owned and mode 0700")
    return path


def file_digest(path: Path) -> str:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o600):
            raise PrivateStateBoundaryError("unsafe private backup file")
        digest = hashlib.sha256()
        while chunk := os.read(descriptor, 65536):
            digest.update(chunk)
        after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size,
                                       after.st_mtime_ns, after.st_ctime_ns):
            raise PrivateStateBoundaryError("backup changed during hashing")
        return digest.hexdigest()
    finally:
        os.close(descriptor)


def _create_file(path: Path) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600)
    os.close(descriptor)


def _sync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _copy_database(source: Path, destination: Path) -> None:
    _create_file(destination)
    # A separate source connection avoids calling backup on a writer connection
    # which holds a reserved lock. The caller retains the source writer locks.
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as reader:
        with closing(sqlite3.connect(destination)) as writer:
            reader.backup(writer, pages=64)
            if writer.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise PrivateStateBoundaryError("backup integrity check failed")
    descriptor = os.open(destination, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def foundation_projection(connection: sqlite3.Connection) -> dict:
    tables = {
        "metadata": ("app_metadata", "key"),
        "private_state": ("private_state", "record_key"),
        "migration_history": ("migration_history", "applied_at, migration_id"),
        "audit_events": ("audit_events", "event_id"),
    }
    return {key: [dict(row) for row in connection.execute(
        f"SELECT * FROM {table} ORDER BY {ordering}")]
        for key, (table, ordering) in tables.items()}


def create_backup(foundation: PrivateStateStore, observer=None) -> dict:
    """Freeze both databases against writers and produce a complete receipt last.

    The Observer caller must also hold its installation maintenance lock.
    Foundation's reserved SQLite lock excludes its existing writers without
    changing Foundation tables, history, or audit semantics.
    """
    root = private_directory(foundation.database_path.parent)
    if foundation.database_path.name != "private-state.sqlite3":
        raise PrivateStateBoundaryError("unexpected Foundation database identity")
    if observer is not None and observer.database_path != root / "observer-state.sqlite3":
        raise PrivateStateBoundaryError("Observer backup is outside private state")
    directory = private_directory(private_directory(root / "backups") / uuid4().hex)
    with ExitStack() as stack:
        source = stack.enter_context(closing(foundation._connect()))
        source.execute("BEGIN IMMEDIATE")
        observer_connection = None
        if observer is not None:
            observer_connection = stack.enter_context(closing(observer._connect()))
            observer_connection.execute("BEGIN IMMEDIATE")
        try:
            foundation_data = foundation_projection(source)
            metadata = {row["key"]: row["value"] for row in foundation_data["metadata"]}
            databases = {"private-state.sqlite3": foundation.database_path}
            versions = {"foundation": int(metadata["private_schema_version"]),
                        "observer": None}
            projections = {"foundation": hashlib.sha256(
                canonical_bytes(foundation_data)).hexdigest()}
            if observer_connection is not None:
                databases["observer-state.sqlite3"] = observer.database_path
                versions["observer"] = observer.schema_version
                projections["observer"] = hashlib.sha256(canonical_bytes(
                    observer._snapshot_connection(observer_connection))).hexdigest()
            hashes = {}
            for filename, source_path in sorted(databases.items()):
                _copy_database(source_path, directory / filename)
                hashes[filename] = file_digest(directory / filename)
            receipt = {"contract": "synapsys_lab_private_backup.v1",
                       "backup_id": directory.name, "schema_versions": versions,
                       "files": hashes, "snapshot_sha256": projections}
            descriptor = os.open(directory / "receipt.json",
                                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600)
            with os.fdopen(descriptor, "wb") as output:
                output.write(canonical_bytes(receipt))
                output.flush()
                os.fsync(output.fileno())
            _sync_directory(directory)
            _sync_directory(directory.parent)
            return receipt
        finally:
            if observer_connection is not None:
                observer_connection.rollback()
            source.rollback()


def inspect_backup(private_root: Path, backup_id: str) -> dict:
    if not isinstance(backup_id, str) or not _BACKUP_ID.fullmatch(backup_id):
        raise PrivateStateBoundaryError("invalid closed backup identity")
    root = Path(private_root)
    directory = root / "backups" / backup_id
    # Inspection never creates missing backup directories.
    for path in (root, root / "backups", directory):
        metadata = path.lstat()
        if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) != 0o700):
            raise PrivateStateBoundaryError("unsafe backup directory")
    file_digest(directory / "receipt.json")
    descriptor = os.open(directory / "receipt.json", os.O_RDONLY | os.O_NOFOLLOW)
    try:
        raw = os.read(descriptor, 16385)
    finally:
        os.close(descriptor)
    if len(raw) > 16384:
        raise PrivateStateBoundaryError("oversized backup receipt")
    receipt = json.loads(raw.decode("utf-8"))
    if (canonical_bytes(receipt) != raw or set(receipt) != {
            "contract", "backup_id", "schema_versions", "files", "snapshot_sha256"}
            or receipt["contract"] != "synapsys_lab_private_backup.v1"
            or receipt["backup_id"] != backup_id):
        raise PrivateStateBoundaryError("invalid backup receipt")
    filenames = receipt["files"]
    if (not isinstance(filenames, dict) or "private-state.sqlite3" not in filenames
            or not set(filenames) <= _FILES
            or set(receipt["schema_versions"]) != {"foundation", "observer"}):
        raise PrivateStateBoundaryError("invalid backup file set")
    versions = receipt["schema_versions"]
    if (type(versions["foundation"]) is not int or versions["foundation"] not in {1, 2}
            or versions["observer"] not in (None, 1)
            or isinstance(versions["observer"], bool)
            or ("observer-state.sqlite3" in filenames) != (versions["observer"] == 1)):
        raise PrivateStateBoundaryError("unsupported backup schema")
    if {path.name for path in directory.iterdir()} != set(filenames) | {"receipt.json"}:
        raise PrivateStateBoundaryError("unexpected backup contents")
    for filename, expected in filenames.items():
        if file_digest(directory / filename) != expected:
            raise PrivateStateBoundaryError("backup digest mismatch")
    return receipt


def prepare_recovery(private_root: Path, backup_id: str, *, authorized: bool = False,
                     foundation_versions: tuple[int, ...] = (1, 2),
                     observer_versions: tuple[int, ...] = (1,)) -> dict:
    """Prepare a fresh compatible state directory; never overwrite live data.

    Package replacement and selection of the prepared directory are separate
    operator/packaging operations. Empty observer_versions represents Foundation
    alone, which does not open the preserved Observer database.
    """
    if authorized is not True:
        raise PermissionError("explicit private recovery authorization required")
    if (not foundation_versions or any(type(v) is not int or v not in (1, 2)
                                      for v in foundation_versions)
            or any(type(v) is not int or v != 1 for v in observer_versions)):
        raise PrivateStateBoundaryError("unknown recovery compatibility policy")
    root = private_directory(Path(private_root))
    receipt = inspect_backup(root, backup_id)
    versions = receipt["schema_versions"]
    if versions["foundation"] not in foundation_versions:
        raise PrivateStateBoundaryError("Foundation recovery schema incompatible")
    if (observer_versions and versions["observer"] is not None
            and versions["observer"] not in observer_versions):
        raise PrivateStateBoundaryError("Observer recovery schema incompatible")
    source = root / "backups" / backup_id
    destination = private_directory(private_directory(root / "recovery") / uuid4().hex)
    for filename in sorted(receipt["files"]):
        _copy_database(source / filename, destination / filename)
    recovered_foundation = PrivateStateStore(destination / "private-state.sqlite3")
    with closing(recovered_foundation._connect(query_only=True)) as connection:
        connection.execute("BEGIN")
        digest = hashlib.sha256(canonical_bytes(foundation_projection(connection))).hexdigest()
        connection.rollback()
    if digest != receipt["snapshot_sha256"]["foundation"]:
        raise PrivateStateBoundaryError("recovered Foundation snapshot mismatch")
    if "observer-state.sqlite3" in receipt["files"]:
        from .observer_state import ObserverStateStore
        recovered = ObserverStateStore(destination)
        if hashlib.sha256(canonical_bytes(recovered.snapshot())).hexdigest() != receipt["snapshot_sha256"]["observer"]:
            raise PrivateStateBoundaryError("recovered Observer snapshot mismatch")
    # Recheck the immutable inputs before returning a usable recovery reference.
    if inspect_backup(root, backup_id) != receipt:
        raise PrivateStateBoundaryError("backup changed during recovery")
    _sync_directory(destination)
    _sync_directory(destination.parent)
    return {"outcome": "recovery_prepared", "backup_id": backup_id,
            "recovery_reference": "recovery/" + destination.name,
            "schema_versions": versions, "live_state_replaced": False,
            "package_installed": False}
