from __future__ import annotations

from .security_client import HTTPConnection, make_server
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile
import threading
import tomllib
import unittest

from synapsys_lab.bundle import (
    BundleValidationError,
    VerifiedWebBundle,
    load_installed_bundle,
)
from synapsys_lab.state import PrivateStateStore


ROOT = Path(__file__).resolve().parents[1]
WEB_ROOT = ROOT / "web"
PACKAGED_WEB_ROOT = ROOT / "src" / "synapsys_lab" / "web"
BUNDLE_FILES = {"app.js", "bundle-manifest.json", "index.html", "styles.css"}
VALID_MIGRATION = "foundation-v1-to-v2"


class LocalPackageTests(unittest.TestCase):
    def test_package_metadata_embeds_exact_bundle_and_excludes_mutable_state(self) -> None:
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(project["project"]["dependencies"], [])
        package_data = project["tool"]["setuptools"]["package-data"]["synapsys_lab"]
        self.assertEqual(
            set(package_data),
            {
                "defaults.json",
                "web_bundle.json",
                *(f"web/{name}" for name in BUNDLE_FILES),
            },
        )
        self.assertNotIn("data-files", project["tool"]["setuptools"])
        self.assertFalse(any("sqlite" in path.lower() for path in package_data))
        for name in BUNDLE_FILES:
            self.assertEqual(
                (PACKAGED_WEB_ROOT / name).read_bytes(),
                (WEB_ROOT / name).read_bytes(),
            )

    def test_web_bundle_is_closed_and_hash_verified(self) -> None:
        bundle = VerifiedWebBundle.from_directory(WEB_ROOT)
        self.assertEqual(
            {asset.path for asset in bundle.assets},
            {"app.js", "index.html", "styles.css"},
        )
        with tempfile.TemporaryDirectory() as directory:
            replacement = Path(directory) / "web"
            replacement.mkdir()
            for name in BUNDLE_FILES:
                shutil.copy2(WEB_ROOT / name, replacement / name)
            (replacement / "app.js").write_bytes(
                (replacement / "app.js").read_bytes() + b"\n"
            )
            with self.assertRaises(BundleValidationError):
                VerifiedWebBundle.from_directory(replacement)

    def test_package_resource_loader_reads_the_exact_packaged_copy(self) -> None:
        bundle = load_installed_bundle()
        self.assertEqual(
            {asset.path: asset.content for asset in bundle.assets},
            {
                name: (PACKAGED_WEB_ROOT / name).read_bytes()
                for name in {"app.js", "index.html", "styles.css"}
            },
        )

    def test_web_bundle_rejects_symlinked_directory_and_asset(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real_bundle = self._copy_bundle(root / "real-web")
            linked_bundle = root / "linked-web"
            linked_bundle.symlink_to(real_bundle, target_is_directory=True)
            with self.assertRaises(BundleValidationError):
                VerifiedWebBundle.from_directory(linked_bundle)

            replacement = self._copy_bundle(root / "replacement-web")
            external = root / "external-app.js"
            external.write_bytes((WEB_ROOT / "app.js").read_bytes())
            (replacement / "app.js").unlink()
            (replacement / "app.js").symlink_to(external)
            with self.assertRaises(BundleValidationError):
                VerifiedWebBundle.from_directory(replacement)

    def test_packaged_host_serves_only_verified_local_assets(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = PrivateStateStore(Path(directory) / "private-state.sqlite3")
            bundle = VerifiedWebBundle.from_directory(WEB_ROOT)
            server = make_server(store, port=0, bundle=bundle)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            port = server.server_address[1]
            try:
                for request_path, source_name, media_type in (
                    ("/", "index.html", "text/html"),
                    ("/index.html", "index.html", "text/html"),
                    ("/styles.css", "styles.css", "text/css"),
                    ("/app.js", "app.js", "text/javascript"),
                ):
                    status, headers, body = self._get(port, request_path)
                    self.assertEqual(status, 200)
                    self.assertTrue(headers["content-type"].startswith(media_type))
                    self.assertEqual(body, (WEB_ROOT / source_name).read_bytes())
                    self.assertIn("default-src 'self'", headers["content-security-policy"])
                status, _, payload = self._get(port, "/bundle-manifest.json")
                self.assertEqual(status, 404)
                self.assertEqual(json.loads(payload)["error"], "not_found")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

    def test_replacement_keeps_seeded_state_history_and_audit_outside_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            state_path = base / "private" / "private-state.sqlite3"
            first_bundle_path = self._copy_bundle(base / "install-one" / "web")
            second_bundle_path = self._copy_bundle(base / "install-two" / "web")
            self.assertFalse(state_path.is_relative_to(first_bundle_path))
            self.assertFalse(state_path.is_relative_to(second_bundle_path))

            first_store = PrivateStateStore(state_path)
            first_server = make_server(
                first_store,
                port=0,
                bundle=VerifiedWebBundle.from_directory(first_bundle_path),
            )
            first_server.server_close()
            with sqlite3.connect(state_path) as connection:
                connection.execute(
                    "INSERT INTO private_state(record_key, schema_version, value_json, updated_at) "
                    "VALUES (?, ?, ?, ?)",
                    ("seeded", 1, '{"private":true}', "2026-01-01T00:00:00Z"),
                )
            preflight = first_store.preflight_update(VALID_MIGRATION)
            applied = first_store.confirm_update(
                VALID_MIGRATION,
                preflight["plan_identity"],
            )
            self.assertEqual(applied["outcome"], "applied")
            before_replacement = first_store.snapshot()

            replacement_store = PrivateStateStore(state_path)
            replacement_server = make_server(
                replacement_store,
                port=0,
                bundle=VerifiedWebBundle.from_directory(second_bundle_path),
            )
            replacement_server.server_close()
            self.assertEqual(replacement_store.snapshot(), before_replacement)
            self.assertEqual(len(before_replacement["private_state"]), 1)
            self.assertEqual(len(before_replacement["migration_history"]), 1)
            self.assertEqual(len(before_replacement["audit_events"]), 1)

    @staticmethod
    def _copy_bundle(target: Path) -> Path:
        target.mkdir(parents=True)
        for name in BUNDLE_FILES:
            shutil.copy2(WEB_ROOT / name, target / name)
        return target

    @staticmethod
    def _get(port: int, path: str) -> tuple[int, dict[str, str], bytes]:
        connection = HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            connection.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
            response = connection.getresponse()
            headers = {key.lower(): value for key, value in response.getheaders()}
            return response.status, headers, response.read()
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
