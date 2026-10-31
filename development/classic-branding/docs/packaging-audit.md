# Local package and web-bundle audit mapping

This document defines the package boundary and its expected verification. It is not a build, installation, runtime, or test result.

## Package-owned artifacts

The Python distribution owns the `synapsys_lab` modules, `defaults.json`, `web_bundle.json`, and the four files installed inside `synapsys_lab/web`:

- `bundle-manifest.json`, retained for compatibility and bundle inspection.
- `index.html`, the browser entry point.
- `styles.css`, the local stylesheet.
- `app.js`, the same-origin API client and interaction logic.

The source-owned files under `web/` are included byte-for-byte by package metadata. The Python package does not rewrite them. `web_bundle.json` records the trusted snapshot digest of each included file, and startup rejects a missing, additional-contract, incompatible, or digest-mismatched runtime bundle before opening the HTTP listener.

The manifest, development tests, validation report, and `package.json` remain source evidence. Only the manifest and its three declared runtime files are installed as runtime web data.

## Mutable-state separation

The distribution contains no SQLite database, seeded state, migration-history record, audit record, or writable runtime directory. Mutable data remains at the stable location selected by `RuntimeConfig.state_path`: an absolute `$XDG_DATA_HOME` location when supplied, otherwise `$HOME/.local/share/synapsys-lab/private-state.sqlite3`.

Package installation or replacement changes package-owned files only. Host initialization validates an existing supported schema without inserting or rewriting records; only an empty new database receives the foundation tables and metadata. Reopening the stable database therefore preserves private records, schema metadata, migration history, and audit events.

## Runtime mapping

| Requirement | Package mechanism | Proposed verification artifact |
| --- | --- | --- |
| Exact offline UI bundle | Closed package-data list plus SHA-256 verification | `tests/test_local_package.py` metadata and digest cases |
| Loopback-only host | Existing immutable `127.0.0.1` configuration | `tests/test_host.py` and packaged runtime smoke |
| Same-origin UI | Bundle contract and CSP restrict connections to self | Web bundle tests and packaged browser smoke |
| No mutable state in package | Wheel inputs list only code, configuration, documentation, and immutable web files | Package artifact inspection and metadata test |
| Replacement preserves state | Both package versions resolve the same external state path | Seeded replacement case in `tests/test_local_package.py` and installation integration profile |
| Bundle/API compatibility | Both package and web manifest require API version `1` | Bundle validation and status/update contract tests |
| No command or external operation path | Runtime dependencies are empty and application modules use standard-library local facilities only | `tests/test_safety.py` and instrumented runtime verification |

## Package verification procedure

The approved packaging profile should build the local wheel, enumerate its records, and compare them with `pyproject.toml`, `ARTIFACTS.json`, and `web_bundle.json`. Installation verification should use an environment with Internet access unavailable and dependency resolution disabled. Replacement verification should seed private state, perform the valid controlled update, capture the complete application-owned database projection, replace the installed distribution, and compare the projection after reopening.

Runtime smoke should start the installed entry point, confirm that the listening address is `127.0.0.1`, load all three web resources and the version 1 status endpoint, and reject non-loopback host requests. Browser acceptance remains owned by its subsequent web acceptance work order.
