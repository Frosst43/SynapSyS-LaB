"""Pure normalization of bounded historical factory-report bytes.

parse_factory_report returns a JSON-serializable dictionary with these keys:
source_id (canonical UUID or null), format (historical-result, historical-failure,
or null), profile_id (factory-checks/1), report_sha256, declared_status (PASS,
FAIL_OR_INTERRUPTED, or null), identities, report_time, controls, diagnostics,
structurally_complete, and evidence_status (always UNVERIFIED).

identities contains before/after for results or source for failures. Each identity
contains individually validated commit/tree strings or null and clean_worktree
(true only for an exactly empty status string, false for dirty, null if invalid).
These are declared facts, not authenticated revisions. Raw identity extras are
ignored in projection but participate in the required exact before == after check.

Each control contains label, started_at, finished_at, exit_code, observed_outcome
(ZERO_EXIT or NONZERO_EXIT), expected_log_sha256, and evidence_status=UNVERIFIED.
Times are normalized to UTC with six fractional digits and Z. Accepted timestamps
use calendar dates, a T/t/space separator, seconds, optional microseconds, and an
explicit Z or numeric offset. No clock is consulted.

Records retain producer order, including independently valid duplicate records,
so a duplicate cannot conceal an observed nonzero exit. Cross-record chronology
errors remain diagnostic; intrinsically invalid records are omitted. If report
 time is unavailable, independently valid records survive with INVALID_TIMESTAMP;
the report cannot be complete. Missing observations are never manufactured.

Only a fully coherent clean PASS result is structurally_complete. Failure reports
always remain incomplete and carry INTERRUPTED, including empty observations.
Completeness describes structure only: profile identity expresses intended
interpretation, hashes are unverified expectations, and no producer identity,
source authentication, global health, testcase count, or Beta acceptance is given.

Diagnostics are sorted, unique members of a fixed vocabulary (at most 26 codes).
Raw bytes must be exact bytes and at most 1 MiB; rejected oversized/non-byte input
has a null digest. Every bounded byte input is hashed exactly, even if malformed
or unsupported. No source text, commands, paths, messages, or extras are emitted.
"""

from datetime import datetime, timezone
import hashlib
import re
from uuid import UUID

from .bounded_json import DecodeError, strict_object


_MAX_BYTES = 1048576
_CONTROLS = frozenset({
    "doctor", "source_policy", "contract_registry", "dependency_lock", "sbom",
    "test_authority", "collection", "regression", "api_smoke", "security",
    "package",
})
_FORMATS = {
    "factory-gates-result.json": "historical-result",
    "factory-gates-failure.json": "historical-failure",
}
_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:[.,][0-9]{1,6})?"
    r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9]"
    r"(?::[0-5][0-9](?:[.,][0-9]{1,6})?)?)"
)


def _hex(value, length):
    return (type(value) is str and len(value) == length
            and all(character in "0123456789abcdef" for character in value))


def _source_id(value):
    if type(value) is not str or len(value) != 36:
        return None
    try:
        return value if str(UUID(value)) == value else None
    except ValueError:
        return None


def _timestamp(value):
    if type(value) is not str or len(value) > 48 or not _TIME.fullmatch(value):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is None:
            return None
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _stamp(value):
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _identity(value, codes):
    facts = {"commit": None, "tree": None, "clean_worktree": None}
    if type(value) is not dict:
        codes.add("INVALID_IDENTITY")
        return facts
    for field in ("commit", "tree"):
        if _hex(value.get(field), 40):
            facts[field] = value[field]
        else:
            codes.add("INVALID_IDENTITY")
    status = value.get("worktree_status")
    if type(status) is not str:
        codes.add("INVALID_IDENTITY")
    else:
        facts["clean_worktree"] = status == ""
        if status != "":
            codes.add("DIRTY_WORKTREE")
    return facts


def _observations(records, report_time, codes):
    observations = []
    if type(records) is not list:
        codes.add("INVALID_RECORDS")
        return observations
    seen = set()
    previous_end = None
    for record in records:
        if type(record) is not dict:
            codes.add("INVALID_RECORD")
            continue
        label = record.get("label")
        known = type(label) is str and label in _CONTROLS
        if not known:
            codes.add("UNKNOWN_CONTROL")
        elif label in seen:
            codes.add("DUPLICATE_CONTROL")
        else:
            seen.add(label)
        argv = record.get("argv")
        valid_argv = type(argv) is list and all(type(arg) is str for arg in argv)
        if not valid_argv:
            codes.add("INVALID_ARGV")
        exit_code = record.get("exit_code")
        valid_exit = type(exit_code) is int
        if not valid_exit:
            codes.add("INVALID_EXIT_CODE")
        log_hash = record.get("log_sha256")
        valid_hash = _hex(log_hash, 64)
        if not valid_hash:
            codes.add("INVALID_HASH")
        start = _timestamp(record.get("started_at"))
        end = _timestamp(record.get("finished_at"))
        valid_times = start is not None and end is not None
        if not valid_times:
            codes.add("INVALID_TIMESTAMP")
        else:
            if start > end or (report_time is not None and end > report_time):
                codes.add("CHRONOLOGY_ERROR")
                valid_times = False
            if previous_end is not None and start < previous_end:
                codes.add("CHRONOLOGY_ERROR")
            if start <= end:
                previous_end = end
        if not (known and valid_argv and valid_exit and valid_hash and valid_times):
            continue
        if exit_code != 0:
            codes.add("NONZERO_EXIT")
        observations.append({
            "label": label,
            "started_at": _stamp(start),
            "finished_at": _stamp(end),
            "exit_code": exit_code,
            "observed_outcome": "ZERO_EXIT" if exit_code == 0 else "NONZERO_EXIT",
            "expected_log_sha256": log_hash,
            "evidence_status": "UNVERIFIED",
        })
    return observations


def parse_factory_report(filename, raw, *, source_id):
    """Normalize supplied bytes without acquiring any source-opening authority."""
    codes = set()
    result = {
        "source_id": _source_id(source_id),
        "format": None,
        "profile_id": "factory-checks/1",
        "report_sha256": None,
        "declared_status": None,
        "identities": {},
        "report_time": None,
        "controls": [],
        "diagnostics": [],
        "structurally_complete": False,
        "evidence_status": "UNVERIFIED",
    }

    def finish():
        result["diagnostics"] = sorted(codes)
        return result

    if result["source_id"] is None:
        codes.add("INVALID_SOURCE_ID")
    supported = type(filename) is str and filename in _FORMATS
    if not supported:
        codes.add("UNSUPPORTED")
    if type(raw) is not bytes:
        codes.add("INVALID_RAW_TYPE")
        return finish()
    if len(raw) > _MAX_BYTES:
        codes.add("SIZE_LIMIT")
        return finish()
    result["report_sha256"] = hashlib.sha256(raw).hexdigest()
    if not supported:
        return finish()
    try:
        data = strict_object(raw, maximum=_MAX_BYTES)
    except DecodeError as error:
        if error.code == "JSON_DEPTH_LIMIT":
            codes.add("JSON_DEPTH_LIMIT")
        elif error.code == "SIZE_LIMIT":
            codes.add("SIZE_LIMIT")
        else:
            codes.add("PARSE_ERROR")
        return finish()
    # Both historical formats lack a contract field. Even null is unsupported.
    if "contract" in data:
        codes.add("UNSUPPORTED")
        return finish()
    result["format"] = _FORMATS[filename]
    is_result = result["format"] == "historical-result"
    status = data.get("status")
    if type(status) is str and status in ("PASS", "FAIL_OR_INTERRUPTED"):
        result["declared_status"] = status
    expected_status = "PASS" if is_result else "FAIL_OR_INTERRUPTED"
    if status != expected_status:
        codes.add("INVALID_STATUS")
    report_time = _timestamp(data.get("finished_at" if is_result else "at"))
    if report_time is None:
        codes.add("INVALID_TIMESTAMP")
    else:
        result["report_time"] = _stamp(report_time)
    if is_result:
        result["identities"] = {
            field: _identity(data.get(field), codes) for field in ("before", "after")
        }
        if data.get("before") != data.get("after"):
            codes.add("IDENTITY_DRIFT")
        unchanged = data.get("runtime_unchanged")
        if type(unchanged) is not bool:
            codes.add("INVALID_RUNTIME_UNCHANGED")
        elif unchanged is not True:
            codes.add("RUNTIME_CHANGED")
        for field in ("verifier_sha256", "environment_inventory_sha256"):
            if not _hex(data.get(field), 64):
                codes.add("INVALID_HASH")
        scope = data.get("scope")
        if type(scope) is not str or not scope.strip():
            codes.add("INVALID_SCOPE")
    else:
        codes.add("INTERRUPTED")
        result["identities"] = {"source": _identity(data.get("source"), codes)}
        if any(type(data.get(field)) is not str for field in ("type", "message")):
            codes.add("INVALID_FAILURE_FIELDS")
    result["controls"] = _observations(data.get("records"), report_time, codes)
    if is_result:
        observed = {record["label"] for record in result["controls"]}
        if observed != _CONTROLS:
            codes.add("MISSING_CONTROLS")
        result["structurally_complete"] = (
            not codes and len(result["controls"]) == len(_CONTROLS)
        )
    return finish()
