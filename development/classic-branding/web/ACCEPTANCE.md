# Packaged Firefox acceptance specification

This report defines the browser-domain acceptance procedure for the exact packaged SynapSyS-Lab web bundle. It is a verification specification, not a claim that a browser, build, package, or test has been executed.

## Acceptance boundary

The browser profile must use a maintained Firefox release and open the installed Python application's fixed IPv4 loopback origin. It must not use browser installation or PWA behavior. Internet access must be unavailable for the complete scenario.

The package under evaluation must expose the verified bundle described by `web/bundle-manifest.json` and `src/synapsys_lab/web_bundle.json`. Its runtime files remain exactly `index.html`, `styles.css`, and `app.js`; this acceptance order adds no runtime resource and does not alter their recorded digests.

Before navigation, the verification profile must create an isolated private database through the approved local application fixture, leave it at schema version 1, and seed exactly one private-state record. Migration history and audit events must initially be empty. The profile must start the packaged host with that isolated stable state path and retain the same process and database throughout the browser scenario.

## Browser scenario

The Firefox runner imports `web/tests/firefox.acceptance.mjs` into the loaded application document and invokes `runFirefoxAcceptance(window)`. The scenario requires all of the following observable outcomes:

1. The document finishes its local bootstrap and visibly renders `SynapSyS-Lab`, a non-placeholder installed version, healthy application and database states, schema version 1, zero applied migrations, and the empty-audit message.
2. The confirmation control is disabled before review. The document exposes a skip link, main landmark, labelled migration selector, status announcement region, audit column headings, and logical interactive-element order.
3. Preflight of `foundation-v1-to-v2` visibly reports `ready`, transition 1 to 2, one preserved private record, and a non-empty plan identity. Confirmation becomes available only for that reviewed result.
4. Explicit confirmation visibly reports successful preservation. Refreshed status shows schema version 2, exactly one applied migration, and exactly one local `migration_applied` audit row for `foundation-v1-to-v2`.
5. Repeating preflight for the valid migration visibly reports `already_applied`, keeps confirmation disabled, and states that no duplicate change was created. Schema version, applied count, and audit-row count remain unchanged.
6. Preflight of `invalid-schema-jump-v1-to-v3` visibly reports `rejected`, exposes `schema_transition_not_sequential`, keeps confirmation disabled, and states that the database was not modified. Schema version, applied count, and audit-row count remain unchanged.
7. Every browser resource entry recorded during the scenario resolves to the document's loopback origin. No browser-installation manifest, service-worker registration, canvas element, remote asset, external endpoint, or application GPU surface is present in the document or immutable runtime sources.

## Network and prohibited-capability instrumentation

Before the first navigation, the browser profile must install request observation and reject any request whose destination is not the packaged application's exact loopback origin. The observer must cover navigation, stylesheet, module, fetch, redirect, worker, font, image, media, and speculative requests. The test must fail rather than permit an outbound request.

The browser profile must also install pre-navigation guards that fail if application code attempts browser worker registration, accelerated canvas context creation, three-dimensional rendering, or a browser GPU interface. Platform activity initiated independently by Firefox is outside the application boundary; the guards and static scan apply to application-controlled calls.

Static verification must scan the three manifest-listed runtime files and the acceptance fixture for remote schemes, non-versioned or cross-origin API endpoints, browser-installation metadata, background-worker creation, dynamic executable loading, accelerated canvas calls, and browser GPU calls. `app.js` must continue to pass only relative `/api/v1/` paths to its same-origin request implementation.

## Accessibility checks

The basic-accessibility profile must combine the assertions in the Firefox scenario with keyboard inspection. Focus must reach the skip link, refresh control, labelled migration selector, preflight control, and confirmation control in document order. The confirmation control must remain disabled until an allowed preflight is reviewed. Status and outcome changes must remain available as text, the outcome region must announce changes politely, table headings must retain column scope, and no workflow may require pointer-only input.

## Evidence mapping

| Required behavior | Acceptance artifact or observation |
| --- | --- |
| Exact offline production bundle | `web/bundle-manifest.json`, package verification configuration, and manifest-listed resource observations |
| Identity, installed version, and health | Initial visible assertions in `firefox.acceptance.mjs` |
| Migration and audit status | Initial and post-confirmation visible assertions |
| Explicit review and confirmation | Initially disabled confirmation plus ready-preflight identity and transition assertions |
| Preserved private state | Seeded record count shown during review and successful-confirmation message |
| Idempotent replay | `already_applied` result with unchanged visible counts and disabled confirmation |
| Invalid migration safety | Rejection diagnostic with unchanged visible counts and disabled confirmation |
| Loopback-only requests | Pre-navigation request observer plus same-origin resource-entry assertions |
| No PWA or application GPU behavior | Manifest constraints, immutable-source scan, DOM assertions, and pre-navigation prohibited-capability guards |
| Basic accessibility | Semantic assertions and Firefox keyboard inspection |

A verification result is valid only when the browser profile identifies the tested package and exact web-bundle manifest, preserves its request and prohibited-capability observations, and reports each scenario assertion separately.
