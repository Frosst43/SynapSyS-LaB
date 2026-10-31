# Controlled update audit mapping

This mapping defines the reviewable behavior expected from the version 1 loopback update contract. It is not an execution or verification record.

| Outcome | Private state | Schema metadata | Migration history | Audit event |
| --- | --- | --- | --- | --- |
| Successful confirmation | Existing records remain byte-for-byte represented by the same stored fields | Advances once inside the transaction | One `applied` row keyed by the stable migration identifier | One `migration_applied` event in the same transaction |
| Repeated confirmation | Unchanged | Unchanged | No duplicate row | No duplicate event |
| Reused migration identifier with different plan identity | Unchanged | Unchanged | Existing row retained; conflicting plan rejected | No new event |
| Invalid packaged plan | Unchanged | Unchanged | No row | No event |
| Unknown plan or wrong identity | Unchanged | Unchanged | No row | No event |
| Stale confirmation | Unchanged by confirmation | Unchanged by confirmation | No row | No event |
| Transaction failure | Rolled back | Rolled back | Rolled back | Rolled back |

## Contract boundaries

- `POST /api/v1/updates/preflight` accepts only a bundled migration identifier and performs database reads through a query-only connection.
- A ready response exposes the deterministic SHA-256 plan identity that the user interface must display and return during confirmation.
- `POST /api/v1/updates/confirm` accepts only the bundled migration identifier and exact reviewed identity.
- The registry contains declarative metadata changes only. It accepts no source text, command, callable, file path, remote location, or executable operation.
- Confirmation serializes writers with one SQLite transaction and commits schema metadata, migration history, and the success audit event together.
- A stored migration identifier is idempotent only for its exact original plan identity. Reusing that identifier for different semantics fails closed before mutation.
- Status responses project the durable schema version, migration history, and local audit records through the existing version 1 same-origin contract.

## Evidence mapping

- Stable identity and closed-registry behavior: `tests/test_updates.py`.
- Read-only deterministic preflight: `tests/test_updates.py` snapshot comparison.
- Valid preservation and atomic history/audit recording: `tests/test_updates.py` complete table projections.
- Idempotent replay: `tests/test_updates.py` and `tests/test_update_api.py` before/after comparisons.
- Invalid and stale rejection: both update test modules compare complete durable projections.
- Transaction rollback: an instrumented local SQLite trigger rejects the audit insert and the test compares every application-owned table before and after confirmation.
- Loopback and request-shape enforcement: `tests/test_update_api.py`; prohibited imports and execution paths remain covered by `tests/test_safety.py`.
