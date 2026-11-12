"""Pure, bounded observer projection of SynapSyS's contract registry.

This does not open a source, fetch GitHub, validate schema files, authenticate a
producer, or confer release/health authority. Upstream references are pinned to
the operator-selected 'develop' revision observed on 2026-11-12.
"""

from hashlib import sha256
import json
import re

from .bounded_json import DecodeError, strict_object


UPSTREAM_REPOSITORY = "Frosst43/SynapSyS"
UPSTREAM_BRANCH = "develop"
UPSTREAM_COMMIT = "b17b4cb6eef7a77c75051df4cf56fe9e2559758d"
BASELINE_REGISTRY_SHA256 = "2767c528a93de7c82054689d565b4f3c376a0e16991cac23ff45de5813b37862"
MAX_REGISTRY_BYTES = 256 * 1024
_EXPECTED_KEYS = frozenset({
    "allowed_statuses", "budget_profiles", "contract", "entries",
    "generated_from", "registry_sha256",
})
_ENTRY_KEYS = frozenset({
    "budget_profile", "consumers", "declared_contracts", "owner",
    "schema_id", "schema_limits", "schema_path", "schema_sha256",
    "status", "supersedes",
})
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_PATH = re.compile(r"schemas/[A-Za-z0-9_.-]+\.json\Z")
_SCHEMA_ID = re.compile(r"https://synapsys\.local/schemas/[A-Za-z0-9_.-]+\.json\Z")
_LABEL = re.compile(r"[A-Za-z0-9_.:-]{1,160}\Z")

# Exact registry-derived owner, path and content identities from the approved
# upstream revision. Other contracts may exist; this is a compatibility watchlist,
# not a copy of all 110 upstream schemas or a blanket permission to interpret them.
TRACKED_SCHEMAS = {
    "artifact_manifest.v1": ("schemas/artifact_manifest_v1_schema.json", "17c242bf3ac8f4d3ec3848f74ba1c0dd2672b3a50e6cbed306366f09a7273163"),
    "execution_evidence.v1": ("schemas/execution_evidence_v1_schema.json", "ccefa6098a518fc7f1e0b88e68e69fbeffba6198b1ecf0a3f40c0b0c8338f926"),
    "hyperia_dispatch.v1": ("schemas/hyperia_dispatch_v1_schema.json", "a968f8e5811c0489732e1a0a962170ef5c56ee639646c170ac675bda19b97a95"),
    "hyperia_governed_run_receipt.v1": ("schemas/hyperia_governed_run_receipt_v1_schema.json", "b5025f7a69299c7940aa5a351aa14c68312a426caf84dc62efb31d760b9e9aba"),
    "hyperia_incremental_verification_profile_catalog.v1": ("schemas/hyperia_incremental_verification_profile_catalog_v1_schema.json", "2b215a55bfef8fec939495a927646d083e14135481dfcae94647143df2f95fbd"),
    "hyperia_project_snapshot.v1": ("schemas/hyperia_project_snapshot_v1_schema.json", "88d4ab6146a0da37926d520159282160a354d60b7930be26bcd9232cba057c96"),
    "hyperia_project_snapshot.v2": ("schemas/hyperia_project_snapshot_v2_schema.json", "b0ea78660a1c2f7eb668965733195ecb5f680a12a1481d707bcbc72234b0ff38"),
    "hyperia_provenance.v1": ("schemas/hyperia_provenance_v1_schema.json", "4a551fcf92e7ab9a8ed9c3fdbb0d4e6a9aa52fa4db8b9a821638de6e8c911e53"),
    "hyperia_result.v1": ("schemas/hyperia_result_v1_schema.json", "4fba6ec99130a8e17b3f6ca9e9fd1f2f3667ef2482a87c2cfd04bd6a516545fe"),
    "qa_hyperia_review.v1": ("schemas/qa_hyperia_review_v1_schema.json", "9b7ad6f561de1da4788d1e7bddaa8cbb1051e0e1fa6cea3a9a52d7998fd5c924"),
    "security_hyperia_review.v1": ("schemas/security_hyperia_review_v1_schema.json", "6824f6dfc654e8eb10cd6b745eb03a6bdb3f091a8c2769637c826019ccd31ca6"),
}

def _safe_label(value):
    return type(value) is str and _LABEL.fullmatch(value) is not None

def _safe_path(value):
    return (type(value) is str and len(value) <= 200 and ".." not in value
            and _PATH.fullmatch(value) is not None
            and value != "schemas/contract_registry_v1.json")

def _valid_entry(entry):
    if type(entry) is not dict or set(entry) != _ENTRY_KEYS:
        return False
    if (not _safe_path(entry["schema_path"])
            or type(entry["schema_id"]) is not str
            or _SCHEMA_ID.fullmatch(entry["schema_id"]) is None
            or (entry["schema_id"].rsplit("/", 1)[-1] != entry["schema_path"].rsplit("/", 1)[-1]
                and (entry["schema_path"], entry["schema_id"]) != (
                    "schemas/agent_response_schema.json",
                    "https://synapsys.local/schemas/runtime_result.v1.json"))
            or type(entry["schema_sha256"]) is not str
            or _SHA256.fullmatch(entry["schema_sha256"]) is None
            or entry["status"] not in ("ACTIVE", "COMPATIBILITY")
            or not _safe_label(entry["owner"])
            or not _safe_label(entry["budget_profile"])):
        return False
    for key, limit in (("consumers", 32), ("declared_contracts", 32),
                       ("supersedes", 16)):
        values = entry[key]
        if type(values) is not list or len(values) > limit:
            return False
        if any((not _safe_path(item) if key == "supersedes"
                else not (type(item) is str and 0 < len(item) <= 200))
               for item in values):
            return False
        if len(values) != len(set(values)):
            return False
    limits = entry["schema_limits"]
    if type(limits) is not dict or len(limits) > 12:
        return False
    return all(_safe_label(key) and type(value) is int and 0 <= value <= 33_554_432
               for key, value in limits.items())

def inspect_contract_registry(raw):
    """Inspect complete caller-supplied bytes and report metadata only.

    Identical self-hashes establish *self-consistency*, never authenticity.
    The pinned 'develop' digest is reviewed provenance metadata, not proof
    that a supplied byte stream was obtained from the declared upstream.
    No untrusted free text is returned; unknown contracts never gain authority.
    """
    result = {
        "contract": "synapsys_lab.upstream_registry_inspection.v1",
        "source_repository": UPSTREAM_REPOSITORY,
        "source_branch": UPSTREAM_BRANCH,
        "baseline_commit": UPSTREAM_COMMIT,
        "source_bytes_sha256": (sha256(raw).hexdigest() if type(raw) is bytes and len(raw) <= MAX_REGISTRY_BYTES
                                else None),
        "registry_digest_matches": False,
        "baseline_matches": False,
        "entries_count": None,
        "active_count": None,
        "compatibility_count": None,
        "tracked_schemas": {},
        "state": "INVALID_UNVERIFIED",
        "evidence_status": "UNVERIFIED",
        "validation_scope": "REGISTRY_OUTER_STRUCTURE_AND_SELF_HASH_ONLY",
        "diagnostics": [],
    }
    codes = set()
    def finish():
        result["diagnostics"] = sorted(codes)
        return result

    try:
        document = strict_object(raw, maximum=MAX_REGISTRY_BYTES)
    except DecodeError as error:
        codes.add(error.code if error.code in ("SIZE_LIMIT", "JSON_DEPTH_LIMIT") else "PARSE_ERROR")
        return finish()
    if (set(document) != _EXPECTED_KEYS
            or document.get("contract") != "synapsys.contract_registry.v1"
            or document.get("generated_from") != "schemas/*.json excluding contract_registry_v1.json"
            or document.get("allowed_statuses") != ["ACTIVE", "COMPATIBILITY"]
            or type(document.get("budget_profiles")) is not dict):
        codes.add("INVALID_REGISTRY_HEADER")
        return finish()
    entries = document.get("entries")
    if type(entries) is not list or len(entries) > 512 or not entries:
        codes.add("INVALID_REGISTRY_ENTRIES")
        return finish()
    if any(not _valid_entry(item) for item in entries):
        codes.add("INVALID_REGISTRY_ENTRY")
        return finish()
    paths = [entry["schema_path"] for entry in entries]
    ids = [entry["schema_id"] for entry in entries]
    if len(paths) != len(set(paths)) or len(ids) != len(set(ids)):
        codes.add("DUPLICATE_SCHEMA_IDENTITY")
        return finish()
    declared = document["registry_sha256"]
    if type(declared) is not str or _SHA256.fullmatch(declared) is None:
        codes.add("INVALID_REGISTRY_DIGEST")
        return finish()
    source = {key: value for key, value in document.items() if key != "registry_sha256"}
    encoded = json.dumps(source, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode("utf-8")
    result["registry_digest_matches"] = sha256(encoded).hexdigest() == declared
    if not result["registry_digest_matches"]:
        codes.add("REGISTRY_DIGEST_MISMATCH")
        return finish()

    result["entries_count"] = len(entries)
    result["active_count"] = sum(entry["status"] == "ACTIVE" for entry in entries)
    result["compatibility_count"] = sum(entry["status"] == "COMPATIBILITY" for entry in entries)
    by_path = {entry["schema_path"]: entry for entry in entries}
    for contract, (path, sha) in TRACKED_SCHEMAS.items():
        observed = by_path.get(path)
        if observed is None or contract not in observed["declared_contracts"]:
            result["tracked_schemas"][contract] = "MISSING"
        elif observed["schema_sha256"] == sha and observed["status"] == (
                "COMPATIBILITY" if contract == "hyperia_project_snapshot.v1" else "ACTIVE"):
            result["tracked_schemas"][contract] = "PINNED"
        else:
            result["tracked_schemas"][contract] = "CHANGED"
    result["baseline_matches"] = declared == BASELINE_REGISTRY_SHA256
    if not result["baseline_matches"]:
        codes.add("BASELINE_REGISTRY_DRIFT")
    if any(state != "PINNED" for state in result["tracked_schemas"].values()):
        codes.add("TRACKED_SCHEMA_DRIFT")
    result["state"] = ("BASELINE_MATCHED_UNVERIFIED" if not codes
                       else "DRIFT_UNVERIFIED")
    return finish()
