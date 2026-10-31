const API_VERSION = "1";
const API_ROOT = `/api/v${API_VERSION}`;

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function validateStatusPayload(payload) {
  if (!isRecord(payload) || payload.api_version !== API_VERSION) {
    throw new Error("La respuesta de estado usa un contrato incompatible.");
  }
  if (!isRecord(payload.identity) || typeof payload.identity.name !== "string") {
    throw new Error("La identidad del producto no está disponible.");
  }
  if (typeof payload.installed_version !== "string") {
    throw new Error("La versión instalada no está disponible.");
  }
  if (
    !isRecord(payload.health) ||
    typeof payload.health.status !== "string" ||
    typeof payload.health.database !== "string"
  ) {
    throw new Error("El estado de salud no tiene el formato esperado.");
  }
  if (
    !isRecord(payload.migration_status) ||
    !Number.isInteger(payload.migration_status.schema_version) ||
    !Number.isInteger(payload.migration_status.applied_count)
  ) {
    throw new Error("El estado de migraciones no tiene el formato esperado.");
  }
  if (!Array.isArray(payload.audit_events)) {
    throw new Error("El registro de auditoría no tiene el formato esperado.");
  }
  return payload;
}

export function deriveReviewState(preflight, selectedMigrationId) {
  const ready =
    isRecord(preflight) &&
    preflight.api_version === API_VERSION &&
    preflight.migration_id === selectedMigrationId &&
    preflight.outcome === "ready" &&
    preflight.allowed === true &&
    preflight.confirmation_required === true &&
    typeof preflight.plan_identity === "string" &&
    preflight.plan_identity.length > 0;

  return Object.freeze({
    canConfirm: ready,
    migrationId: ready ? selectedMigrationId : null,
    planIdentity: ready ? preflight.plan_identity : null,
  });
}

export function confirmationPayload(reviewState) {
  if (
    !isRecord(reviewState) ||
    reviewState.canConfirm !== true ||
    typeof reviewState.migrationId !== "string" ||
    typeof reviewState.planIdentity !== "string"
  ) {
    return null;
  }
  return {
    migration_id: reviewState.migrationId,
    plan_identity: reviewState.planIdentity,
  };
}

export function outcomeMessage(result) {
  if (!isRecord(result)) {
    return "La operación no devolvió un resultado válido.";
  }
  switch (result.outcome) {
    case "ready":
      return "Preflight permitido. Revisa la identidad y la transición antes de confirmar.";
    case "applied":
      return `Actualización aplicada. Se preservaron ${result.preserved_record_count ?? 0} registros privados.`;
    case "already_applied":
      return "La migración ya estaba aplicada. La repetición no creó cambios ni eventos duplicados.";
    case "stale_preflight":
      return "El preflight quedó obsoleto. No se modificó el estado; inicia una revisión nueva.";
    case "transaction_rolled_back":
      return "La transacción fue revertida completamente. No quedó ningún cambio durable.";
    case "rejected":
      return "El plan fue bloqueado de forma segura. La base de datos no fue modificada.";
    default:
      return "La operación terminó con un resultado desconocido.";
  }
}

export function createApiClient(fetchImplementation, origin) {
  if (typeof fetchImplementation !== "function") {
    throw new TypeError("Se requiere una implementación de fetch.");
  }
  const localOrigin = new URL(origin).origin;

  async function request(path, options = {}) {
    if (typeof path !== "string" || !path.startsWith(`${API_ROOT}/`)) {
      throw new Error("La ruta solicitada no pertenece a la API local permitida.");
    }
    const target = new URL(path, localOrigin);
    if (target.origin !== localOrigin || target.search || target.hash) {
      throw new Error("Sólo se permiten solicitudes al mismo origen sin parámetros externos.");
    }

    const response = await fetchImplementation(target.pathname, {
      method: options.method ?? "GET",
      headers: options.body ? { "Content-Type": "application/json" } : undefined,
      body: options.body ? JSON.stringify(options.body) : undefined,
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
    });
    const mediaType = response.headers.get("Content-Type") ?? "";
    if (!mediaType.toLowerCase().startsWith("application/json")) {
      throw new Error("El host local devolvió un tipo de contenido inesperado.");
    }
    const payload = await response.json();
    if (!response.ok) {
      const code = isRecord(payload) && typeof payload.error === "string" ? payload.error : "local_request_failed";
      throw new Error(`Solicitud local rechazada: ${code}`);
    }
    return payload;
  }

  return Object.freeze({
    status() {
      return request(`${API_ROOT}/status`);
    },
    preflight(migrationId) {
      return request(`${API_ROOT}/updates/preflight`, {
        method: "POST",
        body: { migration_id: migrationId },
      });
    },
    confirm(payload) {
      return request(`${API_ROOT}/updates/confirm`, {
        method: "POST",
        body: payload,
      });
    },
  });
}

function setText(id, value) {
  document.getElementById(id).textContent = String(value);
}

function renderAuditEvents(events) {
  const body = document.getElementById("audit-events");
  body.replaceChildren();
  if (events.length === 0) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 4;
    cell.textContent = "Todavía no hay eventos de auditoría.";
    row.append(cell);
    body.append(row);
    return;
  }

  for (const event of [...events].reverse()) {
    const row = document.createElement("tr");
    const details = isRecord(event.details)
      ? Object.entries(event.details)
          .map(([key, value]) => `${key}: ${String(value)}`)
          .join(" · ")
      : "Sin detalle";
    const values = [
      event.occurred_at ?? "—",
      event.event_type ?? "—",
      event.migration_id ?? "—",
      details,
    ];
    for (const value of values) {
      const cell = document.createElement("td");
      cell.textContent = String(value);
      row.append(cell);
    }
    body.append(row);
  }
}

function renderStatus(payload) {
  const status = validateStatusPayload(payload);
  setText("product-name", status.identity.name);
  document.title = status.identity.name;
  setText("installed-version", status.installed_version);
  setText("health-status", status.health.status);
  setText("database-health", status.health.database);
  setText("schema-version", status.migration_status.schema_version);
  setText("applied-count", status.migration_status.applied_count);
  const latest = status.migration_status.latest;
  setText(
    "latest-migration",
    isRecord(latest) && typeof latest.migration_id === "string"
      ? `Última: ${latest.migration_id}`
      : "Ninguna registrada",
  );
  renderAuditEvents(status.audit_events);
}

function diagnosticItems(result) {
  if (!isRecord(result) || !Array.isArray(result.diagnostics)) {
    return [];
  }
  return result.diagnostics.map((item) => {
    if (!isRecord(item)) {
      return "Diagnóstico local sin formato";
    }
    const code = typeof item.code === "string" ? item.code : "diagnostic";
    const message = typeof item.message === "string" ? item.message : "";
    return message ? `${code}: ${message}` : code;
  });
}

function renderPreflight(result, selectedMigrationId) {
  const reviewState = deriveReviewState(result, selectedMigrationId);
  document.getElementById("review-placeholder").hidden = true;
  document.getElementById("review-details").hidden = false;
  setText("review-outcome", result.outcome ?? "desconocido");
  setText("review-migration", result.migration_id ?? selectedMigrationId);
  setText("review-identity", result.plan_identity ?? "No disponible");
  const fromVersion = result.from_schema_version ?? "—";
  const toVersion = result.to_schema_version ?? "—";
  setText("review-transition", `${fromVersion} → ${toVersion}`);
  setText("review-preserved", result.preserved_record_count ?? "—");

  const diagnostics = diagnosticItems(result);
  const region = document.getElementById("diagnostic-region");
  const list = document.getElementById("diagnostic-list");
  list.replaceChildren();
  region.hidden = diagnostics.length === 0;
  for (const diagnostic of diagnostics) {
    const item = document.createElement("li");
    item.textContent = diagnostic;
    list.append(item);
  }

  const confirmButton = document.getElementById("confirm-update");
  confirmButton.disabled = !reviewState.canConfirm;
  setText(
    "confirmation-help",
    reviewState.canConfirm
      ? "Plan permitido y revisado. La confirmación enviará exactamente esta identidad."
      : "La confirmación permanece bloqueada porque el preflight no fue permitido.",
  );
  return reviewState;
}

function setOutcome(kind, message) {
  const region = document.getElementById("update-outcome");
  region.dataset.kind = kind;
  region.textContent = message;
}

async function bootstrap() {
  const api = createApiClient(window.fetch.bind(window), window.location.origin);
  const preflightForm = document.getElementById("preflight-form");
  const migrationSelect = document.getElementById("migration-id");
  const preflightButton = document.getElementById("start-preflight");
  const confirmButton = document.getElementById("confirm-update");
  const refreshButton = document.getElementById("refresh-status");
  let reviewed = Object.freeze({ canConfirm: false, migrationId: null, planIdentity: null });

  async function refreshStatus() {
    refreshButton.disabled = true;
    try {
      renderStatus(await api.status());
    } catch (error) {
      setOutcome("error", error instanceof Error ? error.message : "No se pudo leer el estado local.");
    } finally {
      refreshButton.disabled = false;
    }
  }

  refreshButton.addEventListener("click", refreshStatus);

  preflightForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    reviewed = Object.freeze({ canConfirm: false, migrationId: null, planIdentity: null });
    confirmButton.disabled = true;
    preflightButton.disabled = true;
    const migrationId = migrationSelect.value;
    setOutcome("working", "Inspeccionando el plan y el estado privado sin realizar cambios…");
    try {
      const result = await api.preflight(migrationId);
      reviewed = renderPreflight(result, migrationId);
      setOutcome(result.outcome === "rejected" ? "rejected" : "ready", outcomeMessage(result));
    } catch (error) {
      setOutcome("error", error instanceof Error ? error.message : "El preflight local no pudo completarse.");
    } finally {
      preflightButton.disabled = false;
    }
  });

  confirmButton.addEventListener("click", async () => {
    const payload = confirmationPayload(reviewed);
    if (payload === null) {
      confirmButton.disabled = true;
      setOutcome("error", "La confirmación no está disponible sin un preflight permitido y revisado.");
      return;
    }
    confirmButton.disabled = true;
    preflightButton.disabled = true;
    setOutcome("working", "Confirmando exactamente el plan revisado…");
    try {
      const result = await api.confirm(payload);
      reviewed = Object.freeze({ canConfirm: false, migrationId: null, planIdentity: null });
      setOutcome(result.outcome === "rejected" ? "rejected" : "complete", outcomeMessage(result));
      await refreshStatus();
    } catch (error) {
      setOutcome("error", error instanceof Error ? error.message : "La confirmación local no pudo completarse.");
    } finally {
      preflightButton.disabled = false;
    }
  });

  await refreshStatus();
  document.documentElement.dataset.uiReady = "true";
}

if (typeof document !== "undefined" && typeof window !== "undefined") {
  bootstrap().catch((error) => {
    setOutcome("error", error instanceof Error ? error.message : "La interfaz local no pudo iniciarse.");
  });
}
