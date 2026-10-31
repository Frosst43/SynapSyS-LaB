# Web bundle validation specification

This document defines the checks required for the SynapSyS-Lab local UI. It is not a record of executed checks.

## Bundle boundary

The production bundle consists exactly of `index.html`, `styles.css`, and `app.js`, as ordered in `bundle-manifest.json`. The package integration must serve those immutable files from the loopback host without rewriting them. Development tests, this report, and `package.json` are not runtime resources.

## Local-only controls

- The document references only its adjacent stylesheet and module.
- The content policy limits resources, scripts, styles, images, and connections to the document's own origin.
- The API client accepts only version 1 API paths, constructs requests relative to the current origin, rejects decorated targets, and passes only the resulting relative path to the browser request function.
- The bundle declares no remote resource, browser-installation manifest, background worker, external endpoint configuration, font, image, framework, or third-party dependency.
- The interface uses ordinary semantic HTML and CSS. It contains no canvas acceleration, three-dimensional rendering, or application GPU API path.

## Controlled-update behavior

Confirmation begins disabled. A response enables it only when the API version and migration identifier match the current selection, the outcome is `ready`, the plan is allowed, confirmation is required, and a non-empty plan identity is present. Confirmation sends the reviewed migration identifier and exact plan identity. Rejected, stale, applied, and already-applied outcomes clear the confirmation gate.

All values obtained from the local database are rendered with text nodes. The interface does not interpret audit details or diagnostics as markup.

## Required verification profiles

- The manifest profile must compare the three runtime paths with `bundle-manifest.json` and the project artifact manifest.
- Static verification must inspect the production files for remote schemes, non-local endpoints, installation metadata, background workers, dynamic markup injection, and browser GPU facilities.
- Unit verification must exercise response validation, exact-plan confirmation gating, result messages, and same-origin request construction.
- Production-build verification must treat the three manifest-listed UTF-8 files as the dependency-free production output.
- Firefox smoke must load the bundle from the packaged loopback host, observe identity, installed version, health, schema version, migration count, and audit events, then exercise allowed preflight, explicit confirmation, replay, and invalid-plan rejection.
- Accessibility verification must check the skip link, heading hierarchy, labelled controls, keyboard focus order, initially disabled confirmation, tabular audit headings, and polite outcome announcement.
