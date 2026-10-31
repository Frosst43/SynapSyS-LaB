"""Trusted, metadata-only incident consumer for an existing Observer transaction.

The SafeIngestion service owns authentication, source registration, quotas,
descriptor-relative reads, cursors and commit/rollback. This callback owns
only bounded interpretation and persistence. It must never be supplied by a
source document, browser request or model-generated code.
"""

import hashlib
from uuid import UUID

from .incident_receipts import project_incident_receipt
from .private_recovery import canonical_bytes
from .safe_ingestion import SourceBytes, relative_parts


def _identity(source_id, relative_path):
    # Source-specific, path-specific, fixed-size identity; the private path
    # does not enter a projected report or any audit payload.
    source = str(UUID(source_id))
    parts = relative_parts(relative_path)
    return hashlib.sha256(canonical_bytes(
        ["synapsys_lab.incident_location.v1", source, "/".join(parts)]
    )).hexdigest()


def consume_incident_receipts(transaction, records):
    """Persist complete private receipts as sanitized immutable revisions.

    Intended solely as the trusted consume callback passed to
    SafeIngestion.cycle(..., consume=consume_incident_receipts).
    An invalid or changed receipt is preserved as a *diagnostic revision*,
    never a positive incident health signal. A replay of the same source
    metadata and bytes adds no duplicate revision.
    """
    for record in records:
        if not isinstance(record, SourceBytes):
            raise TypeError("only trusted SourceBytes records may be consumed")
        if record.source_family != "incident_receipts" or record.format_hint != "incident_receipt_bytes":
            raise ValueError("not an incident receipt source")
        if (record.coherence != "COHERENT" or type(record.offset) is not int
                or record.offset != 0 or type(record.file_length) is not int
                or record.file_length != len(record.content)
                or type(record.content) is not bytes or len(record.content) > 256 * 1024):
            raise ValueError("incomplete or incoherent incident receipt")
        if (type(record.device) is not int or record.device < 0
                or type(record.inode) is not int or record.inode < 0
                or type(record.mtime_ns) is not int or record.mtime_ns < 0
                or type(record.ctime_ns) is not int or record.ctime_ns < 0):
            raise ValueError("invalid source metadata")
        if hashlib.sha256(record.content).hexdigest() != record.sha256:
            raise ValueError("supplied bytes do not match ingestion digest")
        entity_id = _identity(record.source_id, record.relative_path)
        filename = relative_parts(record.relative_path)[-1]
        projection = project_incident_receipt(filename, record.content,
                                               source_id=record.source_id)
        # Even a checksum-matched producer receipt confers no producer
        # authentication or active fault/health status.
        document = {
            "contract": "synapsys_lab.incident_observation.v1",
            "source_id": record.source_id,
            "source_location_key": entity_id,
            "source_device": record.device,
            "source_inode": record.inode,
            "source_mtime_ns": record.mtime_ns,
            "source_ctime_ns": record.ctime_ns,
            "source_bytes": record.file_length,
            "source_sha256": record.sha256,
            "source_coherence": record.coherence,
            "projection": projection,
            "interpretation": ("HEADER_AND_DIGEST_MATCHED_UNVERIFIED"
                               if not projection["diagnostics"]
                               and projection["declared_hash_matches"]
                               else "UNVERIFIED_WITH_DIAGNOSTICS"),
        }
        transaction.put("report", entity_id, document)
