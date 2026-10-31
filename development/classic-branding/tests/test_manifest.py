from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
import unittest


class ManifestTests(unittest.TestCase):
    def _historical_vm_paths(self, root: Path) -> set[str]:
        """Keep historical VM receipts outside the product artifact contract.

        Historical evidence is independently inventoried by SHA256SUMS. An
        arbitrary undeclared file outside this closed set still fails the
        product manifest test.
        """
        evidence = root / "docs" / "vm-validation"
        # The verified candidate excludes this historical archive entirely.
        # Its absence must not turn an otherwise clean product into a failure.
        if not evidence.exists():
            self.assertFalse(evidence.is_symlink())
            return set()
        self.assertTrue(evidence.is_dir())
        self.assertFalse(evidence.is_symlink())
        checksum_file = evidence / "SHA256SUMS"
        self.assertFalse(checksum_file.is_symlink())
        paths = {"docs/vm-validation/SHA256SUMS"}
        lines = checksum_file.read_text(encoding="utf-8").splitlines()
        self.assertTrue(lines, "historical VM evidence inventory is empty")
        for line in lines:
            digest, separator, relative = line.partition("  ")
            self.assertEqual(separator, "  ", "invalid historical checksum line")
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
            member = PurePosixPath(relative)
            self.assertFalse(member.is_absolute())
            self.assertNotIn("..", member.parts)
            self.assertNotIn(".", member.parts)
            self.assertEqual(member.as_posix(), relative)
            member_path = evidence / member
            self.assertFalse(member_path.is_symlink())
            name = member_path.relative_to(root).as_posix()
            self.assertNotIn(name, paths, "duplicate historical VM evidence")
            paths.add(name)

        present = {
            file.relative_to(root).as_posix()
            for file in evidence.rglob("*")
            if file.is_file()
        }
        self.assertEqual(paths, present, "historical VM evidence inventory drift")
        return paths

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
        historical = self._historical_vm_paths(root)
        self.assertTrue(historical.isdisjoint(declared))
        found.difference_update(historical)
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
