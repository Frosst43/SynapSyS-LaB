import assert from "node:assert/strict";
import test from "node:test";

import {
  confirmationPayload,
  createApiClient,
  deriveReviewState,
  outcomeMessage,
  validateStatusPayload,
} from "../app.js";

const readyPreflight = Object.freeze({
  api_version: "1",
  migration_id: "foundation-v1-to-v2",
  plan_identity: "stable-plan-identity",
  outcome: "ready",
  allowed: true,
  confirmation_required: true,
  from_schema_version: 1,
  to_schema_version: 2,
  preserved_record_count: 3,
  diagnostics: [],
});

test("confirmation is gated by an exact ready preflight", () => {
  const reviewed = deriveReviewState(readyPreflight, "foundation-v1-to-v2");
  assert.equal(reviewed.canConfirm, true);
  assert.deepEqual(confirmationPayload(reviewed), {
    migration_id: "foundation-v1-to-v2",
    plan_identity: "stable-plan-identity",
  });

  for (const changed of [
    { outcome: "rejected" },
    { allowed: false },
    { confirmation_required: false },
    { plan_identity: "" },
    { migration_id: "different-plan" },
  ]) {
    const state = deriveReviewState(
      { ...readyPreflight, ...changed },
      "foundation-v1-to-v2",
    );
    assert.equal(state.canConfirm, false);
    assert.equal(confirmationPayload(state), null);
  }
});

test("status validation covers every visible contract group", () => {
  const payload = {
    api_version: "1",
    identity: { name: "SynapSyS-Lab" },
    installed_version: "0.0.0",
    health: { status: "ok", database: "ok" },
    migration_status: { schema_version: 1, applied_count: 0, latest: null },
    audit_events: [],
  };
  assert.equal(validateStatusPayload(payload), payload);
  assert.throws(
    () => validateStatusPayload({ ...payload, audit_events: null }),
    /auditoría/,
  );
  assert.throws(
    () => validateStatusPayload({ ...payload, api_version: "2" }),
    /incompatible/,
  );
});

test("outcome copy distinguishes preservation, replay, rollback, and rejection", () => {
  assert.match(outcomeMessage({ outcome: "applied", preserved_record_count: 4 }), /4 registros/);
  assert.match(outcomeMessage({ outcome: "already_applied" }), /no creó cambios/);
  assert.match(outcomeMessage({ outcome: "transaction_rolled_back" }), /revertida completamente/);
  assert.match(outcomeMessage({ outcome: "rejected" }), /bloqueado de forma segura/);
});

test("API client sends only same-origin relative versioned requests", async () => {
  const calls = [];
  const fakeFetch = async (path, options) => {
    calls.push({ path, options });
    return {
      ok: true,
      headers: { get: () => "application/json; charset=utf-8" },
      async json() {
        return readyPreflight;
      },
    };
  };
  const client = createApiClient(fakeFetch, "http://127.0.0.1:8765");
  await client.preflight("foundation-v1-to-v2");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].path, "/api/v1/updates/preflight");
  assert.equal(calls[0].options.credentials, "same-origin");
  assert.equal(calls[0].options.redirect, "error");
  assert.deepEqual(JSON.parse(calls[0].options.body), {
    migration_id: "foundation-v1-to-v2",
  });
});
