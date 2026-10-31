from __future__ import annotations

import json
from pathlib import Path
import unittest


class ManifestTests(unittest.TestCase):
    def test_manifest_lists_every_proposed_artifact(self) -> None:
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / "ARTIFACTS.json").read_text(encoding="utf-8"))
        declared = {entry["path"] for entry in manifest["artifacts"]}
        found = {
            "ARTIFACTS.json",
            "README.md",
            "pyproject.toml",
            "requirements.txt",
            "standalone-release.json",
        }
        for base in (
            root / "src" / "synapsys_lab",
            root / "tests",
            root / "docs",
            root / "web",
        ):
            found.update(
                path.relative_to(root).as_posix()
                for path in base.rglob("*")
                if path.is_file()
                and path.suffix != ".pyc"
                and "__pycache__" not in path.parts
            )
        self.assertEqual(declared, found)
        self.assertEqual(manifest["runtime"]["dependencies"], [])
        self.assertFalse(manifest["runtime"]["mutable_state_packaged"])
        self.assertTrue(manifest["runtime"]["web_bundle_present"])
        self.assertEqual(
            manifest["runtime"]["web_bundle_manifest"],
            "web/bundle-manifest.json",
        )
        self.assertEqual(manifest["runtime"]["update_api_version"], "1")


if __name__ == "__main__":
    unittest.main()
