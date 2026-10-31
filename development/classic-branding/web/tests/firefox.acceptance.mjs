const VALID_MIGRATION = "foundation-v1-to-v2";
const INVALID_MIGRATION = "invalid-schema-jump-v1-to-v3";

function assert(condition, message) {
  if (!condition) {
    throw new Error(`Firefox acceptance assertion failed: ${message}`);
  }
}

function element(documentObject, id) {
  const value = documentObject.getElementById(id);
  assert(value !== null, `missing #${id}`);
  return value;
}

function text(documentObject, id) {
  return element(documentObject, id).textContent.trim();
}

function auditRows(documentObject) {
  return [...element(documentObject, "audit-events").querySelectorAll("tr")].map(
    (row) => [...row.querySelectorAll("td")].map((cell) => cell.textContent.trim()),
  );
}

async function waitFor(windowObject, predicate, description, timeoutMilliseconds = 8000) {
  const started = windowObject.performance.now();
  while (windowObject.performance.now() - started < timeoutMilliseconds) {
    if (predicate()) {
      return;
    }
    await new Promise((resolve) => windowObject.setTimeout(resolve, 25));
  }
  throw new Error(`Firefox acceptance timeout: ${description}`);
}

function assertInitialAccessibility(documentObject) {
  const skipLink = documentObject.querySelector('a.skip-link[href="#main-content"]');
  assert(skipLink !== null, "the skip link must target the main content");
  assert(documentObject.querySelector("main#main-content") !== null, "main landmark missing");
  assert(documentObject.querySelector('label[for="migration-id"]') !== null, "migration selector label missing");
  assert(
    element(documentObject, "update-outcome").getAttribute("role") === "status",
    "update outcome must be a status region",
  );
  assert(
    element(documentObject, "update-outcome").getAttribute("aria-live") === "polite",
    "update outcome must announce politely",
  );
  const headings = [...documentObject.querySelectorAll("#audit-heading, thead th")];
  assert(headings.length === 5, "audit heading and four column headings must be present");
  assert(
    [...documentObject.querySelectorAll("thead th")].every(
      (heading) => heading.getAttribute("scope") === "col",
    ),
    "audit headings must identify columns",
  );

  const interactive = [...documentObject.querySelectorAll("a[href], button, select")];
  const preflightIndex = interactive.indexOf(element(documentObject, "start-preflight"));
  const confirmationIndex = interactive.indexOf(element(documentObject, "confirm-update"));
  assert(preflightIndex >= 0 && confirmationIndex > preflightIndex, "confirmation must follow preflight in focus order");
}

function assertVisibleStatus(documentObject, expected) {
  assert(text(documentObject, "product-name") === "SynapSyS-Lab", "product identity not visible");
  const installedVersion = text(documentObject, "installed-version");
  assert(installedVersion.length > 0 && !installedVersion.includes("Cargando"), "installed version not visible");
  assert(text(documentObject, "health-status") === "ok", "application health is not ok");
  assert(text(documentObject, "database-health") === "ok", "database health is not ok");
  assert(text(documentObject, "schema-version") === String(expected.schemaVersion), "unexpected schema version");
  assert(text(documentObject, "applied-count") === String(expected.appliedCount), "unexpected applied count");
  assert(auditRows(documentObject).length === expected.auditRows, "unexpected audit row count");
}

function submitPreflight(documentObject, migrationId) {
  const selector = element(documentObject, "migration-id");
  selector.value = migrationId;
  assert(selector.value === migrationId, `migration option ${migrationId} is unavailable`);
  element(documentObject, "preflight-form").requestSubmit();
}

export async function runFirefoxAcceptance(windowObject = globalThis.window) {
  assert(windowObject && windowObject.document, "a loaded Firefox window is required");
  const documentObject = windowObject.document;
  assert(windowObject.location.hostname === "127.0.0.1", "the application must use fixed IPv4 loopback");

  await waitFor(
    windowObject,
    () => documentObject.documentElement.dataset.uiReady === "true",
    "local UI bootstrap",
  );

  assertInitialAccessibility(documentObject);
  assert(element(documentObject, "confirm-update").disabled, "confirmation must begin disabled");
  assertVisibleStatus(documentObject, { schemaVersion: 1, appliedCount: 0, auditRows: 1 });
  assert(
    auditRows(documentObject)[0].join(" ").includes("Todavía no hay eventos"),
    "empty audit state not visible",
  );

  submitPreflight(documentObject, VALID_MIGRATION);
  await waitFor(
    windowObject,
    () => text(documentObject, "review-outcome") === "ready",
    "valid preflight review",
  );
  assert(text(documentObject, "review-migration") === VALID_MIGRATION, "reviewed migration differs from selection");
  assert(text(documentObject, "review-transition") === "1 → 2", "valid transition not visible");
  assert(text(documentObject, "review-preserved") === "1", "seeded private record is not reported as preserved");
  assert(text(documentObject, "review-identity").length === 64, "stable plan identity not visible");
  assert(!element(documentObject, "confirm-update").disabled, "ready preflight did not enable confirmation");

  element(documentObject, "confirm-update").click();
  await waitFor(
    windowObject,
    () =>
      element(documentObject, "update-outcome").dataset.kind === "complete" &&
      text(documentObject, "schema-version") === "2" &&
      text(documentObject, "applied-count") === "1",
    "confirmed update and refreshed status",
  );
  assert(
    text(documentObject, "update-outcome").includes("Se preservaron 1 registros privados"),
    "successful preservation outcome not visible",
  );
  assertVisibleStatus(documentObject, { schemaVersion: 2, appliedCount: 1, auditRows: 1 });
  const appliedAudit = auditRows(documentObject)[0].join(" ");
  assert(appliedAudit.includes("migration_applied"), "success audit event not visible");
  assert(appliedAudit.includes(VALID_MIGRATION), "audit migration identity not visible");

  submitPreflight(documentObject, VALID_MIGRATION);
  await waitFor(
    windowObject,
    () => text(documentObject, "review-outcome") === "already_applied",
    "idempotent replay result",
  );
  assert(element(documentObject, "confirm-update").disabled, "replay must not enable confirmation");
  assert(
    text(documentObject, "update-outcome").includes("no creó cambios ni eventos duplicados"),
    "idempotent replay message not visible",
  );
  assertVisibleStatus(documentObject, { schemaVersion: 2, appliedCount: 1, auditRows: 1 });

  submitPreflight(documentObject, INVALID_MIGRATION);
  await waitFor(
    windowObject,
    () => text(documentObject, "review-outcome") === "rejected",
    "invalid migration rejection",
  );
  assert(element(documentObject, "confirm-update").disabled, "rejected plan must not enable confirmation");
  assert(
    text(documentObject, "diagnostic-list").includes("schema_transition_not_sequential"),
    "invalid-transition diagnostic not visible",
  );
  assert(
    text(documentObject, "update-outcome").includes("base de datos no fue modificada"),
    "safe rejection message not visible",
  );
  assertVisibleStatus(documentObject, { schemaVersion: 2, appliedCount: 1, auditRows: 1 });

  assert(documentObject.querySelector('link[rel="manifest"]') === null, "browser-installation manifest is prohibited");
  assert(documentObject.querySelector("canvas") === null, "canvas surfaces are outside the application boundary");
  const foreignResources = windowObject.performance
    .getEntriesByType("resource")
    .map((entry) => new URL(entry.name, windowObject.location.href))
    .filter((resource) => resource.origin !== windowObject.location.origin);
  assert(foreignResources.length === 0, "a browser resource used a non-local origin");

  return Object.freeze({
    identity: text(documentObject, "product-name"),
    schemaVersion: Number(text(documentObject, "schema-version")),
    appliedCount: Number(text(documentObject, "applied-count")),
    auditRowCount: auditRows(documentObject).length,
    validOutcome: "applied",
    replayOutcome: "already_applied",
    invalidOutcome: "rejected",
  });
}
