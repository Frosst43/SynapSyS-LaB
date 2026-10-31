"""Conservative, pure projection of SynapSyS private incident receipts.

Compatible with incident_receipt.v1/v2 observed in SynapSyS develop and D2,
2026-10-31. This validates bounded JSON, *outer* shape, metadata and the
producer-declared canonical digest; it does not validate nested producer schema,
authenticate the producer, access incident storage or establish system health.
No exception details, source paths, free text, process data or evidence bodies
are returned.
"""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re
from uuid import UUID

from .bounded_json import DecodeError, strict_object


MAX_BYTES = 256 * 1024
_CONTRACT_V1 = "synapsys.incident_receipt.v1"
_CONTRACT_V2 = "synapsys.incident_receipt.v2"
_V1_FIELDS = frozenset({
    "artifact_sha256", "attempted_transition", "classification", "contract",
    "created_at", "environment", "exception_chain", "expires_at",
    "incident_id", "input_sha256", "model", "provider", "receipt_sha256",
    "retention", "revision", "severity", "stage", "state", "taxonomy",
    "traceback",
})
_V2_FIELDS = frozenset({
    "contract", "incident_id", "execution_id", "operation_id",
    "parent_incident_id", "component", "stage", "taxonomy", "severity",
    "relationship", "created_at", "expires_at", "elapsed_ms", "revision",
    "environment", "exception_chain", "traceback", "process", "evidence",
    "limitations", "classification", "retention", "receipt_sha256",
})
_V1_TAXONOMIES = frozenset({
    "CONTRACT_VIOLATION", "HANDLER_EXECUTION_FAILURE",
    "PERSISTENCE_FAILURE", "STORE_CORRUPTION", "TRANSACTION_FAILURE",
    "UNHANDLED_RUNTIME_EXCEPTION",
})
_V2_TAXONOMIES = _V1_TAXONOMIES | frozenset({
    "DEPENDENCY_FAILURE", "PROCESS_FAILURE", "PROVIDER_FAILURE",
    "SERVICE_OBSERVATION_FAILURE", "TOOL_FAILURE", "VALIDATION_FAILURE",
})
_SEVERITIES = frozenset({"MEDIUM", "HIGH", "CRITICAL"})
_RELATIONSHIPS = frozenset({"PRIMARY", "CLOSE_FAILURE", "DIAGNOSTIC_FAILURE", "RELATED"})
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"incident-[0-9a-f]{32}\Z")
_FILENAME = re.compile(r"(incident-[0-9a-f]{32})\.json\Z")
_LABEL = re.compile(r"[A-Za-z0-9_.:-]{1,120}\Z")
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def _source_id(value):
    if type(value) is not str:
        return None
    try:
        return value if str(UUID(value)) == value else None
    except (ValueError, AttributeError):
        return None


def _label(value):
    return value if type(value) is str and _LABEL.fullmatch(value) else None


def _date(value):
    if type(value) is not str or _UTC.fullmatch(value) is None:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _digest(value, version):
    basis = {name: item for name, item in value.items() if name != "receipt_sha256"}
    try:
        encoded = json.dumps(
            basis, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return None
    return sha256(("synapsys-incident-receipt-" + version + "\0").encode("ascii")
                  + encoded).hexdigest()


def project_incident_receipt(filename, raw, *, source_id):
    """Project complete supplied receipt bytes; never open or execute a source.

    The result is metadata-only and permanently UNVERIFIED, even if the
    producer-declared hash matches. The trusted, authenticated ingestion
    service owns source access, registration, quotas and persistence.
    """
    codes = set()
    result = {
        "source_id": _source_id(source_id),
        "format": None,
        "source_bytes_sha256": None,
        "incident_id": None,
        "created_at": None,
        "component": None,
        "stage": None,
        "taxonomy": None,
        "severity": None,
        "relationship": None,
        "correlation": {
            "execution_id": None, "operation_id": None, "parent_incident_id": None,
        },
        "declared_hash_matches": False,
        "validation_scope": "OUTER_HEADER_AND_DIGEST_ONLY",
        "evidence_status": "UNVERIFIED",
        "diagnostics": [],
    }

    def finish():
        result["diagnostics"] = sorted(codes)
        return result

    if result["source_id"] is None:
        codes.add("INVALID_SOURCE_ID")
    match = _FILENAME.fullmatch(filename) if type(filename) is str else None
    if match is None:
        codes.add("UNSUPPORTED_FILENAME")
    if type(raw) is not bytes:
        codes.add("INVALID_RAW_TYPE")
        return finish()
    if len(raw) > MAX_BYTES:
        codes.add("SIZE_LIMIT")
        return finish()
    result["source_bytes_sha256"] = sha256(raw).hexdigest()
    try:
        document = strict_object(raw, maximum=MAX_BYTES)
    except DecodeError as exc:
        codes.add(exc.code if exc.code in {"SIZE_LIMIT", "JSON_DEPTH_LIMIT"} else "PARSE_ERROR")
        return finish()

    contract = document.get("contract")
    version = ({_CONTRACT_V1: "v1", _CONTRACT_V2: "v2"}.get(contract)
               if type(contract) is str else None)
    if version is None:
        codes.add("UNSUPPORTED_CONTRACT")
        return finish()
    result["format"] = "incident-" + version
    expected_fields = _V1_FIELDS if version == "v1" else _V2_FIELDS
    if set(document) != expected_fields:
        codes.add("INVALID_FIELDS")
        return finish()
    incident_id = document["incident_id"]
    if type(incident_id) is not str or _ID.fullmatch(incident_id) is None:
        codes.add("INVALID_INCIDENT_ID")
    elif match is not None and incident_id != match.group(1):
        codes.add("FILENAME_ID_MISMATCH")
    else:
        result["incident_id"] = incident_id

    if document["classification"] != "REDACTED_SECURITY_EVIDENCE" or document["retention"] != "TTL_30_DAYS":
        codes.add("INVALID_RETENTION")
    created = _date(document["created_at"])
    expires = _date(document["expires_at"])
    if created is None or expires is None or expires != created + timedelta(days=30):
        codes.add("INVALID_TIMESTAMPS")
    else:
        result["created_at"] = document["created_at"]

    taxonomy = document["taxonomy"]
    allowed = _V1_TAXONOMIES if version == "v1" else _V2_TAXONOMIES
    if type(taxonomy) is str and taxonomy in allowed:
        result["taxonomy"] = taxonomy
    else:
        codes.add("INVALID_TAXONOMY")
    severity = document["severity"]
    if type(severity) is str and severity in _SEVERITIES:
        result["severity"] = severity
    else:
        codes.add("INVALID_SEVERITY")
    if version == "v2":
        for field in ("component", "stage"):
            label = _label(document[field])
            if label is None:
                codes.add("INVALID_LABEL")
            else:
                result[field] = label
        relationship = document["relationship"]
        if type(relationship) is str and relationship in _RELATIONSHIPS:
            result["relationship"] = relationship
        else:
            codes.add("INVALID_RELATIONSHIP")
        for field in ("execution_id", "operation_id"):
            value = document[field]
            if value is not None and _label(value) is None:
                codes.add("INVALID_CORRELATION")
            else:
                result["correlation"][field] = value
        parent = document["parent_incident_id"]
        if parent is not None and (type(parent) is not str or _ID.fullmatch(parent) is None):
            codes.add("INVALID_CORRELATION")
        else:
            result["correlation"]["parent_incident_id"] = parent
    else:
        # The v1 stage is arbitrary free text: project only bounded safe labels.
        result["stage"] = _label(document["stage"])

    declared = document["receipt_sha256"]
    calculated = _digest(document, version)
    if (type(declared) is str and _HEX.fullmatch(declared) is not None
            and calculated is not None and declared == calculated):
        result["declared_hash_matches"] = True
    else:
        codes.add("HASH_MISMATCH")

    return finish()
