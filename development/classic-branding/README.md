# SynapSyS-Lab V0.0 Foundation

SynapSyS-Lab is a self-contained local Python application that owns a versioned private SQLite database and serves its bundled browser interface exclusively over IPv4 loopback. The runtime uses only the Python standard library. It does not fetch assets, contact external systems, execute commands, or use GPU APIs.

## Linux installation

Install the verified wheel supplied with the release. Runtime dependencies are
empty, so installation neither resolves nor downloads dependencies:

```text
python -m venv .venv
.venv/bin/python -m pip install --no-index --no-deps /path/to/synapsys_lab-0.0.0-py3-none-any.whl
```

Building from a source checkout is a development operation and requires the
approved local packaging backend; end-user installation does not.

The package installs the immutable web bundle inside the `synapsys_lab/web`
package directory. Package metadata includes exactly
`index.html`, `styles.css`, `app.js`, and `bundle-manifest.json`. On startup,
their SHA-256 digests and manifest contract are checked against the
package-owned verification configuration before the server begins accepting
requests.

The product-owned `standalone-release.json` defines the fixed offline package,
loopback launch probe, and private XDG data boundary used by the trusted
independence check. The verified wheel belongs to this project; SynapSyS is not
a runtime dependency.

Start the installed command:

```text
.venv/bin/synapsys-lab
```

It listens on `127.0.0.1:8765`; the bind address is fixed and is not configurable. Open `http://127.0.0.1:8765/` in a modern browser. The same-origin version 1 endpoints are available below `/api/v1/`.

## Private state

Mutable data is never included in the wheel or stored below the package or web-bundle directories. The database path is:

- `$XDG_DATA_HOME/synapsys-lab/private-state.sqlite3` when `XDG_DATA_HOME` is an absolute path.
- `$HOME/.local/share/synapsys-lab/private-state.sqlite3` otherwise.

The containing directory is created with owner-only permissions, and the
database is set to owner read/write permissions on POSIX systems. Installing a
new package version replaces package-owned code and bundle files without
deleting or initializing over the stable private database.

The application refuses symbolic links, linked database files, unsafe SQLite
sidecars, unowned storage, and an unrecognized existing schema before opening
the state for normal operation. A migration identifier already present in the
history is idempotent only when its stored plan identity matches the packaged
plan exactly.

Before replacing or recovering an installation, stop the application and copy the database to a private backup location. After installation, start the application and inspect health, schema version, migration history, and audit events in the local interface. Restoring a backup consists of stopping the application and replacing only the database at the stable state path.

## Offline verification

The source checkout can be checked with the standard-library test suite:

```text
python -m unittest discover -s tests -v
```

Package verification should build a wheel with the approved Python packaging profile, inspect its file list, install it without Internet access, and start the installed entry point. The runtime check should request `/`, `/styles.css`, `/app.js`, and `/api/v1/status` through `127.0.0.1`, reject a non-loopback `Host` value, and confirm that a seeded database remains unchanged across package replacement except for explicitly confirmed migrations.

These are verification instructions, not a record of executed checks.

## Safety boundary

The application accepts no bind-host option, remote endpoint, migration source, command, plugin, executable input, or browser installation request. Static resources are selected from a closed, hash-verified manifest and are preloaded before startup. Browser requests remain same-origin, and mutable private state stays separate from package-owned files.
