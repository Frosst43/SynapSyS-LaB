"""Installation-local credentials, expiring sessions and minimal security audit.

This database owns authentication state only. It never migrates Foundation or
Observer. Session changes and their audit records commit in one transaction.
"""

from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
from threading import RLock
import time

from .private_recovery import private_directory
from .state import PrivateStateBoundaryError, PrivateStateStore


SESSION_TTL = 28800
CHALLENGE_TTL = 300
MAX_SESSIONS = 32
COOKIE_NAME = "synapsys_lab_session"
CHALLENGE_COOKIE = "synapsys_lab_access"
_TOKEN = re.compile(r"[0-9a-f]{64}\Z")
_CODES = frozenset({
    "host_rejected", "origin_rejected", "authentication_required",
    "csrf_rejected", "credentials_rejected", "request_rejected",
    "rate_limited", "capacity_reached", "method_rejected",
    "capability_forbidden", "login", "logout", "startup", "shutdown",
})
_SCHEMA = (
    "CREATE TABLE security_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE security_sessions (token_hash TEXT PRIMARY KEY, expires_at REAL NOT NULL)",
    "CREATE TABLE security_audit (sequence INTEGER PRIMARY KEY, event_type TEXT NOT NULL, "
    "reason_code TEXT NOT NULL, occurred_at TEXT NOT NULL, previous_hash TEXT NOT NULL, "
    "event_hash TEXT NOT NULL UNIQUE)",
    "CREATE TRIGGER security_audit_no_update BEFORE UPDATE ON security_audit "
    "BEGIN SELECT RAISE(ABORT, 'append_only_audit'); END",
    "CREATE TRIGGER security_audit_no_delete BEFORE DELETE ON security_audit "
    "BEGIN SELECT RAISE(ABORT, 'append_only_audit'); END",
)


class AuthenticationError(Exception):
    def __init__(self, code="authentication_required", status=401):
        super().__init__(code)
        self.code = code
        self.status = status


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _secret(private_root, *, create):
    root = private_directory(Path(private_root))
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    descriptor = None
    try:
        if create:
            try:
                descriptor = os.open("installation-secret", os.O_WRONLY | os.O_CREAT |
                                     os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            except FileExistsError:
                pass
            else:
                try:
                    raw = secrets.token_hex(32).encode("ascii")
                    position = 0
                    while position < len(raw):
                        count = os.write(descriptor, raw[position:])
                        if count <= 0:
                            raise OSError("private credential write failed")
                        position += count
                    os.fsync(descriptor)
                    os.fsync(directory)
                finally:
                    os.close(descriptor)
                    descriptor = None
        descriptor = os.open("installation-secret", os.O_RDONLY | os.O_NOFOLLOW |
                             os.O_NONBLOCK, dir_fd=directory)
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size != 64):
            raise PrivateStateBoundaryError("unsafe installation credential")
        raw = os.read(descriptor, 65)
        after = os.fstat(descriptor)
        identity = lambda item: (item.st_dev, item.st_ino, item.st_size,
                                 item.st_mtime_ns, item.st_ctime_ns)
        if identity(before) != identity(after):
            raise PrivateStateBoundaryError("installation credential changed")
        value = raw.decode("ascii")
        if not _TOKEN.fullmatch(value):
            raise PrivateStateBoundaryError("invalid installation credential")
        return value
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(directory)


def read_access_code(private_root):
    """Explicit local retrieval; never called by an HTTP response or serve output."""
    return _secret(private_root, create=False)


@dataclass(frozen=True, slots=True)
class Session:
    token: str
    csrf_token: str
    expires_at: float


class LocalSecurity:
    def __init__(self, private_root, *, clock=time.time):
        self.private_root = private_directory(Path(private_root))
        self.database_path = self.private_root / "local-security.sqlite3"
        self._boundary = PrivateStateStore(self.database_path)
        self._secret = _secret(self.private_root, create=True).encode("ascii")
        self._clock = clock
        self._last_time = 0.0
        self._mutex = RLock()
        self._attempts = []
        self._host_lock = None
        self._initialize()

    def _now(self):
        self._last_time = max(self._last_time, float(self._clock()))
        return self._last_time

    def _mac(self, purpose, value):
        return hmac.new(self._secret, (purpose + ":" + value).encode("ascii"),
                        hashlib.sha256).hexdigest()

    def _connect(self):
        self._boundary._validate_private_storage(create_database=False)
        connection = sqlite3.connect(self.database_path, timeout=5)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA trusted_schema=OFF")
            return connection
        except BaseException:
            connection.close()
            raise

    def _initialize(self):
        self._boundary._validate_private_storage(create_database=True)
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            actual = {row[0] for row in connection.execute(
                "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'")}
            if not actual:
                for statement in _SCHEMA:
                    connection.execute(statement)
                connection.execute("INSERT INTO security_metadata VALUES ('schema_version', '1')")
            elif actual != set(_SCHEMA):
                raise PrivateStateBoundaryError("unsupported local security schema")
            if dict(connection.execute("SELECT key,value FROM security_metadata")) != {"schema_version": "1"}:
                raise PrivateStateBoundaryError("unsupported local security version")

    def _audit(self, connection, event_type, reason):
        if reason not in _CODES or event_type not in {
                "startup", "shutdown", "authorization", "authorization_rejected",
                "private_change", "capability_forbidden"}:
            raise ValueError("closed security audit code required")
        last = connection.execute("SELECT sequence,event_hash FROM security_audit "
                                  "ORDER BY sequence DESC LIMIT 1").fetchone()
        row = {"sequence": last[0] + 1 if last else 1, "event_type": event_type,
               "reason_code": reason,
               "occurred_at": datetime.fromtimestamp(self._now(), timezone.utc).isoformat(),
               "previous_hash": last[1] if last else "0" * 64}
        row["event_hash"] = hashlib.sha256(_canonical(row)).hexdigest()
        connection.execute("INSERT INTO security_audit VALUES (?, ?, ?, ?, ?, ?)",
                           tuple(row.values()))

    def reject(self, code):
        reason = code if code in _CODES else "request_rejected"
        with self._mutex, closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            self._audit(connection, "capability_forbidden" if reason == "capability_forbidden"
                        else "authorization_rejected", reason)

    def start(self):
        with self._mutex:
            if self._host_lock is not None:
                raise RuntimeError("security host already started")
            descriptor = os.open(self.private_root / "local-host.lock",
                                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            try:
                metadata = os.fstat(descriptor)
                if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                        or metadata.st_uid != os.geteuid()
                        or stat.S_IMODE(metadata.st_mode) != 0o600):
                    raise PrivateStateBoundaryError("unsafe host lock")
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with closing(self._connect()) as connection, connection:
                    connection.execute("BEGIN IMMEDIATE")
                    connection.execute("DELETE FROM security_sessions")
                    self._audit(connection, "startup", "startup")
                self._host_lock = descriptor
            except BaseException:
                os.close(descriptor)
                raise

    def close(self):
        with self._mutex:
            descriptor, self._host_lock = self._host_lock, None
            if descriptor is None:
                return
            try:
                with closing(self._connect()) as connection, connection:
                    connection.execute("BEGIN IMMEDIATE")
                    connection.execute("DELETE FROM security_sessions")
                    self._audit(connection, "shutdown", "shutdown")
            finally:
                os.close(descriptor)

    def challenge(self):
        with self._mutex:
            value = str(int(self._now())) + "." + secrets.token_hex(32)
            token = value + "." + self._mac("challenge", value)
            return token, self._mac("access-csrf", token)

    def login(self, access_code, challenge, csrf):
        with self._mutex:
            now = self._now()
            self._attempts = [value for value in self._attempts if now - value < 60]
            if len(self._attempts) >= 10:
                raise AuthenticationError("rate_limited", 429)
            self._attempts.append(now)
            if not isinstance(challenge, str) or len(challenge) > 160:
                raise AuthenticationError("csrf_rejected", 403)
            parts = challenge.split(".")
            if (len(parts) != 3 or not parts[0].isascii() or not parts[0].isdigit()
                    or not _TOKEN.fullmatch(parts[1]) or not _TOKEN.fullmatch(parts[2])):
                raise AuthenticationError("csrf_rejected", 403)
            value = ".".join(parts[:2])
            if (not 0 <= now - int(parts[0]) < CHALLENGE_TTL
                    or not hmac.compare_digest(parts[2], self._mac("challenge", value))
                    or not isinstance(csrf, str) or not _TOKEN.fullmatch(csrf)
                    or not hmac.compare_digest(csrf, self._mac("access-csrf", challenge))):
                raise AuthenticationError("csrf_rejected", 403)
            if (not isinstance(access_code, str) or not _TOKEN.fullmatch(access_code)
                    or not hmac.compare_digest(access_code.encode("ascii"), self._secret)):
                raise AuthenticationError("credentials_rejected")
            token = secrets.token_hex(32)
            expires = now + SESSION_TTL
            with closing(self._connect()) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("DELETE FROM security_sessions WHERE expires_at<=?", (now,))
                if connection.execute("SELECT COUNT(*) FROM security_sessions").fetchone()[0] >= MAX_SESSIONS:
                    raise AuthenticationError("capacity_reached", 429)
                connection.execute("INSERT INTO security_sessions VALUES (?, ?)",
                                   (self._mac("session", token), expires))
                self._audit(connection, "authorization", "login")
            return Session(token, self._mac("session-csrf", token), expires)

    def authenticate(self, token, csrf=None, *, mutation=False):
        with self._mutex:
            if not isinstance(token, str) or not _TOKEN.fullmatch(token):
                raise AuthenticationError()
            with closing(self._connect()) as connection:
                row = connection.execute("SELECT expires_at FROM security_sessions WHERE token_hash=?",
                                         (self._mac("session", token),)).fetchone()
            if row is None or self._now() >= row[0]:
                raise AuthenticationError()
            expected = self._mac("session-csrf", token)
            if mutation and (not isinstance(csrf, str) or not _TOKEN.fullmatch(csrf)
                             or not hmac.compare_digest(csrf, expected)):
                raise AuthenticationError("csrf_rejected", 403)
            return Session(token, expected, row[0])

    def logout(self, session):
        with self._mutex, closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DELETE FROM security_sessions WHERE token_hash=?",
                               (self._mac("session", session.token),))
            self._audit(connection, "private_change", "logout")

    def audit_page(self, after=0):
        if type(after) is not int or after < 0:
            raise ValueError("invalid audit cursor")
        with self._mutex, closing(self._connect()) as connection:
            return [dict(row) for row in connection.execute(
                "SELECT * FROM security_audit WHERE sequence>? ORDER BY sequence LIMIT 100", (after,))]
