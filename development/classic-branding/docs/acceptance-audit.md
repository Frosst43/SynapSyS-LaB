# Python acceptance audit mapping

This document maps the final Python-domain acceptance requirements to proposed verification artifacts. It is a specification and does not claim that a package was built, installed, started, or tested.

## Acceptance boundary

The acceptance target is the `synapsys-lab` Python distribution and its hash-verified local web bundle. Mutable SQLite state remains outside package-owned files. Runtime traffic is limited to the fixed IPv4 loopback host, and verification must make non-loopback connection attempts unavailable.

The complete durable comparison surface consists of `app_metadata`, `private_state`, `migration_history`, and `audit_events`, using the deterministic projection returned by `PrivateStateStore.snapshot()`.

## Requirement mapping

| Required behavior | Proposed assertion | Verification profile |
| --- | --- | --- |
| Offline Linux installation and opening | Packaging identifies an empty runtime dependency list, the exact immutable bundle files, and no packaged SQLite file; runtime smoke serves the bundle and versioned status endpoint with outbound connects blocked | Python package-build and runtime-smoke |
| Loopback-only operation | The server address is exactly `127.0.0.1`, observed client destinations are loopback, and a non-loopback `Host` value is rejected | Instrumented integration and runtime-smoke |
| Product identity, version, and health | The version 1 status response contains `SynapSyS-Lab`, installed version, and healthy application/database fields | Runtime-smoke |
| Explicit controlled update | Preflight is read-only and returns a stable plan identity; confirmation uses that exact identity | Unit and integration tests |
| Valid-update preservation | The complete `private_state` projection is equal before and after confirmation while schema metadata advances | Unit and integration tests |
| Atomic history and audit | One migration-history row and one matching `migration_applied` audit row share the migration identity and transaction timestamp | Unit and integration tests |
| Idempotent replay | Repeated confirmation returns `already_applied` and leaves the complete snapshot equal | Unit and integration tests |
| Invalid migration safety | The packaged invalid transition returns `schema_transition_not_sequential` and leaves the complete snapshot equal | Unit and integration tests |
| Wrong or stale confirmation safety | An unreviewed identity is rejected; a changed source version produces `stale_preflight`; neither confirmation adds durable records | Unit and integration tests |
| Transactional rollback | An instrumented audit-insert failure returns `atomic_update_failed` and leaves metadata, private state, history, and audit projections equal | Instrumented integration tests |
| Package replacement safety | Two independently verified bundle locations reopen the same external seeded database with a complete snapshot equal before and after replacement | Packaging integration tests |
| No external communication | Socket-connect instrumentation permits only loopback destinations and rejects a representative non-loopback destination before the operating system receives it | Instrumented integration tests |
| No command, subprocess, dynamic execution, native external dependency, or GPU path | AST and immutable-source checks reject prohibited imports, execution calls, remote schemes, service-worker surfaces, and application GPU identifiers; package runtime dependencies remain empty | Static analysis |

## Proposed test cases

`tests/test_acceptance.py` defines final scenarios for:

- Valid preflight and confirmation with preservation, history, audit, and replay comparisons.
- Invalid, wrong-identity, stale, and transaction-failure outcomes with complete snapshot checks.
- Packaged loopback HTTP operation while outbound connection attempts are blocked.
- Package replacement around a seeded and migrated private database.
- Static inspection of application-owned Python and immutable browser sources for prohibited capability paths.

`docs/acceptance-diagnostics.json` supplies the machine-readable expected outcome codes and snapshot relations used to interpret those scenarios.

## Trusted evidence requirements

The trusted runtime should identify the exact wheel and web-bundle manifest under test, build and install without dependency downloads, preserve the instrumented connection observations, and report each assertion separately. Package-build evidence must distinguish immutable distribution files from the external mutable database. Runtime-smoke evidence must record the loopback listener and local resource/status requests. No passing result is implied by this mapping.
