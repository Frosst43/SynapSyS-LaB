"""Application-private SQLite state and transactional update service."""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any

from .updates import MigrationPlan, get_packaged_plan, validate_plan


_SCHEMA_VERSION = 1
_SUPPORTED_SCHEMA_VERSIONS = frozenset({1, 2})
_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS app_metadata (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS private_state (
        record_key TEXT PRIMARY KEY,
        schema_version INTEGER NOT NULL CHECK (schema_version > 0),
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS migration_history (
        migration_id TEXT PRIMARY KEY,
        plan_identity TEXT NOT NULL,
        from_schema_version INTEGER NOT NULL,
        to_schema_version INTEGER NOT NULL,
        outcome TEXT NOT NULL CHECK (outcome = 'applied'),
        applied_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_events (
        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_type TEXT NOT NULL,
        migration_id TEXT UNIQUE,
        occurred_at TEXT NOT NULL,
        details_json TEXT NOT NULL,
        FOREIGN KEY (migration_id) REFERENCES migration_history(migration_id)
    )
    """,
)
_EXPECTED_TABLE_COLUMNS = {
    "app_metadata": ("key", "value"),
    "private_state": ("record_key", "schema_version", "value_json", "updated_at"),
    "migration_history": (
        "migration_id",
        "plan_identity",
        "from_schema_version",
        "to_schema_version",
        "outcome",
        "applied_at",
    ),
    "audit_events": (
        "event_id",
        "event_type",
        "migration_id",
        "occurred_at",
        "details_json",
    ),
}
_SQLITE_SIDECAR_SUFFIXES = ("-journal", "-shm", "-wal")


class PrivateStateBoundaryError(RuntimeError):
    """Raised before SQLite can follow an unsafe private-state path."""


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _diagnostic(code: str, message: str) -> dict[str, str]:
    return {"code": code, "message": message}


def _base_update_response(plan: MigrationPlan | None, outcome: str) -> dict[str, Any]:
    return {
        "api_version": "1",
        "migration_id": plan.migration_id if plan else None,
        "plan_identity": plan.plan_identity if plan else None,
        "outcome": outcome,
    }


class PrivateStateStore:
    """Owns the one SQLite database used by SynapSyS-Lab."""

    def __init__(self, database_path: Path):
        self.database_path = Path(database_path)

    @staticmethod
    def _require_private_regular_file(path: Path, *, create: bool) -> None:
        flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        if create:
            flags |= os.O_CREAT
        try:
            descriptor = os.open(path, flags, 0o600)
        except OSError as error:
            raise PrivateStateBoundaryError(
                "the private database path is missing or unsafe"
            ) from error
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise PrivateStateBoundaryError(
                    "the private database must be one unlinked regular file"
                )
            if os.name == "posix":
                if metadata.st_uid != os.geteuid():
                    raise PrivateStateBoundaryError(
                        "the private database is not owned by the current user"
                    )
                os.fchmod(descriptor, 0o600)
        finally:
            os.close(descriptor)

    def _validate_private_storage(self, *, create_database: bool) -> None:
        if not self.database_path.is_absolute():
            raise PrivateStateBoundaryError(
                "the private database path must be absolute"
            )
        parent = self.database_path.parent
        for component in (parent, *parent.parents):
            if component.is_symlink():
                raise PrivateStateBoundaryError(
                    "the private database directory cannot traverse a symbolic link"
                )
        if parent.exists():
            if not parent.is_dir():
                raise PrivateStateBoundaryError(
                    "the private database parent is not a directory"
                )
        else:
            try:
                parent.mkdir(mode=0o700, parents=True)
            except OSError as error:
                raise PrivateStateBoundaryError(
                    "the private database directory could not be created safely"
                ) from error
        if parent.is_symlink():
            raise PrivateStateBoundaryError(
                "the private database directory cannot be a symbolic link"
            )
        metadata = parent.stat(follow_symlinks=False)
        if not stat.S_ISDIR(metadata.st_mode):
            raise PrivateStateBoundaryError(
                "the private database parent is not a real directory"
            )
        if os.name == "posix":
            if metadata.st_uid != os.geteuid():
                raise PrivateStateBoundaryError(
                    "the private database directory is not operator-owned"
                )
            os.chmod(parent, 0o700, follow_symlinks=False)

        for suffix in _SQLITE_SIDECAR_SUFFIXES:
            sidecar = Path(f"{self.database_path}{suffix}")
            if not (sidecar.exists() or sidecar.is_symlink()):
                continue
            if sidecar.is_symlink():
                raise PrivateStateBoundaryError(
                    "a SQLite sidecar path is a symbolic link"
                )
            sidecar_metadata = sidecar.stat(follow_symlinks=False)
            if (
                not stat.S_ISREG(sidecar_metadata.st_mode)
                or sidecar_metadata.st_nlink != 1
                or (
                    os.name == "posix"
                    and sidecar_metadata.st_uid != os.geteuid()
                )
            ):
                raise PrivateStateBoundaryError(
                    "a SQLite sidecar path is not a private regular file"
                )
            if os.name == "posix":
                os.chmod(sidecar, 0o600, follow_symlinks=False)

        self._require_private_regular_file(
            self.database_path,
            create=create_database,
        )

    def _connect(
        self,
        *,
        query_only: bool = False,
        validate_schema: bool = True,
    ) -> sqlite3.Connection:
        self._validate_private_storage(create_database=False)
        connection = sqlite3.connect(self.database_path, timeout=5.0)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            if validate_schema:
                self._validate_existing_schema(connection)
            if query_only:
                connection.execute("PRAGMA query_only = ON")
        except BaseException:
            # Ownership transfers to the caller only after setup succeeds.
            connection.close()
            raise
        return connection

    @staticmethod
    def _user_tables(connection: sqlite3.Connection) -> set[str]:
        return {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            )
        }

    @staticmethod
    def _validate_existing_schema(connection: sqlite3.Connection) -> None:
        if PrivateStateStore._user_tables(connection) != set(
            _EXPECTED_TABLE_COLUMNS
        ):
            raise PrivateStateBoundaryError(
                "the existing private database schema is not recognized"
            )
        for table, expected_columns in _EXPECTED_TABLE_COLUMNS.items():
            observed = tuple(
                row[1] for row in connection.execute(f"PRAGMA table_info({table})")
            )
            if observed != expected_columns:
                raise PrivateStateBoundaryError(
                    "the existing private database columns are not recognized"
                )
        metadata = dict(connection.execute("SELECT key, value FROM app_metadata"))
        if metadata.get("product_name") != "SynapSyS-Lab":
            raise PrivateStateBoundaryError(
                "the existing private database belongs to another product"
            )
        try:
            schema_version = int(metadata["private_schema_version"])
        except (KeyError, TypeError, ValueError) as error:
            raise PrivateStateBoundaryError(
                "the existing private schema version is invalid"
            ) from error
        if schema_version not in _SUPPORTED_SCHEMA_VERSIONS:
            raise PrivateStateBoundaryError(
                "the existing private schema version is unsupported"
            )

    def initialize(self) -> None:
        self._validate_private_storage(create_database=True)
        # SQLite's context manager commits or rolls back; closing owns cleanup.
        with closing(self._connect(validate_schema=False)) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            if self._user_tables(connection):
                self._validate_existing_schema(connection)
            else:
                for statement in _SCHEMA_STATEMENTS:
                    connection.execute(statement)
                connection.execute(
                    "INSERT INTO app_metadata(key, value) VALUES (?, ?)",
                    ("private_schema_version", str(_SCHEMA_VERSION)),
                )
                connection.execute(
                    "INSERT INTO app_metadata(key, value) VALUES (?, ?)",
                    ("product_name", "SynapSyS-Lab"),
                )
            connection.commit()
        self._validate_private_storage(create_database=False)

    @staticmethod
    def _dict_rows(connection: sqlite3.Connection, statement: str) -> list[dict[str, Any]]:
        return [dict(row) for row in connection.execute(statement).fetchall()]

    def snapshot(self) -> dict[str, list[dict[str, Any]]]:
        """Return a deterministic, complete read-only database projection."""
        with closing(self._connect(query_only=True)) as connection, connection:
            return {
                "metadata": self._dict_rows(
                    connection,
                    "SELECT key, value FROM app_metadata ORDER BY key",
                ),
                "private_state": self._dict_rows(
                    connection,
                    "SELECT record_key, schema_version, value_json, updated_at "
                    "FROM private_state ORDER BY record_key",
                ),
                "migration_history": self._dict_rows(
                    connection,
                    "SELECT migration_id, plan_identity, from_schema_version, "
                    "to_schema_version, outcome, applied_at "
                    "FROM migration_history ORDER BY applied_at, migration_id",
                ),
                "audit_events": self._dict_rows(
                    connection,
                    "SELECT event_id, event_type, migration_id, occurred_at, details_json "
                    "FROM audit_events ORDER BY event_id",
                ),
            }

    def preflight_update(self, migration_id: object) -> dict[str, Any]:
        """Validate a bundled plan using a query-only database connection."""
        plan = get_packaged_plan(migration_id)
        if plan is None:
            response = _base_update_response(None, "rejected")
            response.update(
                allowed=False,
                confirmation_required=False,
                diagnostics=[_diagnostic("unknown_packaged_migration", "The migration is not bundled with this application.")],
            )
            return response

        plan_diagnostics = validate_plan(plan)
        if plan_diagnostics:
            response = _base_update_response(plan, "rejected")
            response.update(
                allowed=False,
                confirmation_required=False,
                from_schema_version=plan.from_schema_version,
                to_schema_version=plan.to_schema_version,
                diagnostics=[
                    _diagnostic(code, "The packaged migration definition did not pass validation.")
                    for code in plan_diagnostics
                ],
            )
            return response

        with closing(self._connect(query_only=True)) as connection, connection:
            applied = connection.execute(
                "SELECT plan_identity FROM migration_history WHERE migration_id = ?",
                (plan.migration_id,),
            ).fetchone()
            preserved_count = connection.execute("SELECT COUNT(*) FROM private_state").fetchone()[0]
            if applied is not None:
                if applied["plan_identity"] != plan.plan_identity:
                    response = _base_update_response(plan, "rejected")
                    response.update(
                        allowed=False,
                        confirmation_required=False,
                        from_schema_version=plan.from_schema_version,
                        to_schema_version=plan.to_schema_version,
                        preserved_record_count=preserved_count,
                        diagnostics=[
                            _diagnostic(
                                "migration_lineage_mismatch",
                                "The stored migration identity differs from the packaged plan.",
                            )
                        ],
                    )
                    return response
                response = _base_update_response(plan, "already_applied")
                response.update(
                    allowed=True,
                    confirmation_required=False,
                    from_schema_version=plan.from_schema_version,
                    to_schema_version=plan.to_schema_version,
                    preserved_record_count=preserved_count,
                    diagnostics=[],
                )
                return response

            metadata = connection.execute(
                "SELECT value FROM app_metadata WHERE key = 'private_schema_version'"
            ).fetchone()
            try:
                current_version = int(metadata["value"]) if metadata else -1
            except (TypeError, ValueError):
                current_version = -1

        if current_version != plan.from_schema_version:
            response = _base_update_response(plan, "rejected")
            response.update(
                allowed=False,
                confirmation_required=False,
                current_schema_version=current_version,
                from_schema_version=plan.from_schema_version,
                to_schema_version=plan.to_schema_version,
                preserved_record_count=preserved_count,
                diagnostics=[_diagnostic("source_version_mismatch", "The private schema is not at the plan's required source version.")],
            )
            return response

        response = _base_update_response(plan, "ready")
        response.update(
            allowed=True,
            confirmation_required=True,
            current_schema_version=current_version,
            from_schema_version=plan.from_schema_version,
            to_schema_version=plan.to_schema_version,
            preserved_record_count=preserved_count,
            diagnostics=[],
        )
        return response

    def confirm_update(self, migration_id: object, plan_identity: object) -> dict[str, Any]:
        """Atomically apply an exact, previously reviewable packaged plan identity."""
        plan = get_packaged_plan(migration_id)
        if plan is None:
            response = _base_update_response(None, "rejected")
            response.update(changed=False, diagnostics=[_diagnostic("unknown_packaged_migration", "The migration is not bundled with this application.")])
            return response
        if not isinstance(plan_identity, str) or plan_identity != plan.plan_identity:
            response = _base_update_response(plan, "rejected")
            response.update(changed=False, diagnostics=[_diagnostic("plan_identity_mismatch", "Confirmation must reference the exact reviewed plan identity.")])
            return response
        plan_diagnostics = validate_plan(plan)
        if plan_diagnostics:
            response = _base_update_response(plan, "rejected")
            response.update(
                changed=False,
                diagnostics=[
                    _diagnostic(code, "The packaged migration definition did not pass validation.")
                    for code in plan_diagnostics
                ],
            )
            return response

        connection: sqlite3.Connection | None = None
        try:
            connection = self._connect()
            connection.execute("BEGIN IMMEDIATE")
            applied = connection.execute(
                "SELECT plan_identity FROM migration_history WHERE migration_id = ?",
                (plan.migration_id,),
            ).fetchone()
            if applied is not None:
                connection.rollback()
                if applied["plan_identity"] != plan.plan_identity:
                    response = _base_update_response(plan, "rejected")
                    response.update(
                        changed=False,
                        audit_event_recorded=False,
                        diagnostics=[
                            _diagnostic(
                                "migration_lineage_mismatch",
                                "The stored migration identity differs from the packaged plan.",
                            )
                        ],
                    )
                    return response
                response = _base_update_response(plan, "already_applied")
                response.update(changed=False, audit_event_recorded=False, diagnostics=[])
                return response

            metadata = connection.execute(
                "SELECT value FROM app_metadata WHERE key = 'private_schema_version'"
            ).fetchone()
            current_version = int(metadata["value"]) if metadata else -1
            if current_version != plan.from_schema_version:
                connection.rollback()
                response = _base_update_response(plan, "stale_preflight")
                response.update(
                    changed=False,
                    current_schema_version=current_version,
                    diagnostics=[_diagnostic("source_version_changed", "Private state changed after the reviewed preflight.")],
                )
                return response

            preserved_count = connection.execute("SELECT COUNT(*) FROM private_state").fetchone()[0]
            for key, value in plan.metadata_updates:
                connection.execute(
                    "INSERT INTO app_metadata(key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, value),
                )
            connection.execute(
                "UPDATE app_metadata SET value = ? WHERE key = 'private_schema_version'",
                (str(plan.to_schema_version),),
            )
            occurred_at = _utc_timestamp()
            connection.execute(
                "INSERT INTO migration_history(" 
                "migration_id, plan_identity, from_schema_version, to_schema_version, outcome, applied_at" 
                ") VALUES (?, ?, ?, ?, 'applied', ?)",
                (
                    plan.migration_id,
                    plan.plan_identity,
                    plan.from_schema_version,
                    plan.to_schema_version,
                    occurred_at,
                ),
            )
            details = json.dumps(
                {
                    "from_schema_version": plan.from_schema_version,
                    "plan_identity": plan.plan_identity,
                    "preserved_record_count": preserved_count,
                    "to_schema_version": plan.to_schema_version,
                },
                ensure_ascii=True,
                separators=(",", ":"),
                sort_keys=True,
            )
            connection.execute(
                "INSERT INTO audit_events(event_type, migration_id, occurred_at, details_json) "
                "VALUES ('migration_applied', ?, ?, ?)",
                (plan.migration_id, occurred_at, details),
            )
            connection.commit()
        except (
            OSError,
            PrivateStateBoundaryError,
            sqlite3.Error,
            TypeError,
            ValueError,
        ):
            if connection is not None:
                try:
                    connection.rollback()
                except sqlite3.Error:
                    pass
            response = _base_update_response(plan, "transaction_rolled_back")
            response.update(
                changed=False,
                audit_event_recorded=False,
                diagnostics=[_diagnostic("atomic_update_failed", "The update transaction was rolled back without a durable change.")],
            )
            return response
        finally:
            if connection is not None:
                connection.close()

        response = _base_update_response(plan, "applied")
        response.update(
            changed=True,
            audit_event_recorded=True,
            preserved_record_count=preserved_count,
            diagnostics=[],
        )
        return response

    def status_payload(self, api_version: str, installed_version: str) -> dict[str, Any]:
        snapshot = self.snapshot()
        metadata = {row["key"]: row["value"] for row in snapshot["metadata"]}
        migrations = snapshot["migration_history"]
        events = []
        for row in snapshot["audit_events"][-50:]:
            event = dict(row)
            try:
                event["details"] = json.loads(event.pop("details_json"))
            except (TypeError, ValueError):
                event["details"] = {"diagnostic": "invalid_local_audit_payload"}
            events.append(event)
        return {
            "api_version": api_version,
            "identity": {"name": metadata.get("product_name", "SynapSyS-Lab")},
            "installed_version": installed_version,
            "health": {"status": "ok", "database": "ok"},
            "migration_status": {
                "schema_version": int(metadata["private_schema_version"]),
                "applied_count": len(migrations),
                "latest": migrations[-1] if migrations else None,
            },
            "audit_events": events,
        }
