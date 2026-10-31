from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest


SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src" / "synapsys_lab"
BANNED_IMPORT_ROOTS = {
    "asyncio",
    "ctypes",
    "ftplib",
    "requests",
    "socket",
    "ssl",
    "subprocess",
    "telnetlib",
    "urllib3",
    "webbrowser",
}
BANNED_CALLS = {
    "compile",
    "eval",
    "exec",
    "importlib.import_module",
    "os.popen",
    "os.system",
}
BANNED_TEXT = (
    "http://",
    "https://",
    "navigator.gpu",
    "serviceworker",
    "webgl",
    "webgpu",
)


def dotted_name(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


class SafetyTests(unittest.TestCase):
    def test_application_has_no_prohibited_import_or_execution_path(self) -> None:
        violations: list[str] = []
        for path in SOURCE_ROOT.glob("*.py"):
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".", 1)[0] in BANNED_IMPORT_ROOTS:
                            violations.append(f"{path.name}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".", 1)[0] in BANNED_IMPORT_ROOTS:
                        violations.append(f"{path.name}: from {node.module}")
                elif isinstance(node, ast.Call):
                    call = dotted_name(node.func)
                    if call in BANNED_CALLS or call.startswith("subprocess."):
                        violations.append(f"{path.name}: call {call}")
            lowered = source.lower()
            for token in BANNED_TEXT:
                if token in lowered:
                    violations.append(f"{path.name}: token {token}")
        self.assertEqual(violations, [])

    def test_dependency_manifest_has_no_runtime_dependencies(self) -> None:
        manifest = (SOURCE_ROOT.parents[1] / "pyproject.toml").read_text(encoding="utf-8")
        self.assertRegex(manifest, re.compile(r"(?m)^dependencies = \[\]$"))
        self.assertNotIn("optional-dependencies", manifest)


if __name__ == "__main__":
    unittest.main()
