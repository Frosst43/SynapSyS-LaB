import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(
  await readFile(resolve(webRoot, "bundle-manifest.json"), "utf8"),
);

async function runtimeSources() {
  return Promise.all(
    manifest.files.map(async (entry) => ({
      path: entry.path,
      source: await readFile(resolve(webRoot, entry.path), "utf8"),
    })),
  );
}

test("manifest identifies the complete immutable runtime bundle", () => {
  assert.equal(manifest.contract, "synapsys_lab_web_bundle.v1");
  assert.equal(manifest.api_version, "1");
  assert.equal(manifest.entrypoint, "index.html");
  assert.deepEqual(
    manifest.files.map((entry) => entry.path),
    ["app.js", "index.html", "styles.css"],
  );
  assert.deepEqual(manifest.runtime_constraints, {
    same_origin_api_prefix: "/api/v1/",
    remote_resources: false,
    service_worker: false,
    installable_browser_application: false,
    application_gpu_api: false,
  });
});

test("runtime bundle contains no remote resource, installation, or GPU path", async () => {
  const sources = await runtimeSources();
  const remoteScheme = new RegExp("(?:ht|f)tps?:" + String.raw`\/\/`, "i");
  const prohibitedNames = [
    ["service", "worker"].join(""),
    ["navigator", "gpu"].join("."),
    ["web", "gl"].join(""),
    ["web", "gpu"].join(""),
    ["get", "context"].join(""),
  ];
  const violations = [];
  for (const { path, source } of sources) {
    if (remoteScheme.test(source)) {
      violations.push(`${path}: remote scheme`);
    }
    const lowered = source.toLowerCase();
    for (const name of prohibitedNames) {
      if (lowered.includes(name)) {
        violations.push(`${path}: ${name}`);
      }
    }
  }
  assert.deepEqual(violations, []);
});

test("document uses local assets and exposes accessible workflow landmarks", async () => {
  const html = await readFile(resolve(webRoot, "index.html"), "utf8");
  assert.match(html, /href="\.\/styles\.css"/);
  assert.match(html, /src="\.\/app\.js"/);
  assert.match(html, /role="status"/);
  assert.match(html, /aria-live="polite"/);
  assert.match(html, /id="confirm-update"[^>]*disabled/);
  assert.doesNotMatch(html, /rel="manifest"/i);
});
