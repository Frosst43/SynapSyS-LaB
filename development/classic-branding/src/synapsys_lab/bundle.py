"""Closed, hash-verified access to the immutable installed web bundle."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from importlib.resources import files
import json
import os
from pathlib import Path, PurePosixPath
import stat
from typing import Any


_EXPECTED_INSTALL_DIRECTORY = "web"
_EXPECTED_MANIFEST = "bundle-manifest.json"
_EXPECTED_ASSETS = {
    "app.js": ("javascript", "text/javascript; charset=utf-8"),
    "index.html": ("html", "text/html; charset=utf-8"),
    "styles.css": ("css", "text/css; charset=utf-8"),
}
_MAX_BUNDLE_FILE_BYTES = 1_048_576


class BundleValidationError(RuntimeError):
    """Raised before startup when package-owned bundle data is incomplete or altered."""


@dataclass(frozen=True, slots=True)
class WebAsset:
    path: str
    media_type: str
    content: bytes


@dataclass(frozen=True, slots=True)
class VerifiedWebBundle:
    """An immutable in-memory projection of the three approved browser assets."""

    assets: tuple[WebAsset, ...]

    @classmethod
    def from_directory(cls, directory: Path) -> "VerifiedWebBundle":
        supplied_root = Path(directory)
        if supplied_root.is_symlink():
            raise BundleValidationError("the web bundle location cannot be a symlink")
        root = supplied_root.resolve(strict=True)
        if not root.is_dir():
            raise BundleValidationError("the web bundle location is not a directory")

        verification = _verification_contract()
        expected_hashes = {
            entry["path"]: entry["sha256"] for entry in verification["files"]
        }
        expected_paths = set(_EXPECTED_ASSETS) | {_EXPECTED_MANIFEST}
        if set(expected_hashes) != expected_paths:
            raise BundleValidationError("the web verification file set is not closed")

        contents: dict[str, bytes] = {}
        for relative_path in sorted(expected_paths):
            candidate = root / relative_path
            if candidate.is_symlink():
                raise BundleValidationError("a web bundle entry cannot be a symlink")
            try:
                descriptor = os.open(
                    candidate,
                    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                )
            except OSError as error:
                raise BundleValidationError(
                    "a required web bundle entry is unavailable"
                ) from error
            try:
                metadata = os.fstat(descriptor)
                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_size > _MAX_BUNDLE_FILE_BYTES
                ):
                    raise BundleValidationError(
                        "a required web bundle entry is not a bounded regular file"
                    )
                chunks = []
                remaining = _MAX_BUNDLE_FILE_BYTES + 1
                while remaining:
                    chunk = os.read(descriptor, min(65_536, remaining))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                content = b"".join(chunks)
                if len(content) > _MAX_BUNDLE_FILE_BYTES:
                    raise BundleValidationError("a web bundle entry is oversized")
            finally:
                os.close(descriptor)
            digest = hashlib.sha256(content).hexdigest()
            if digest != expected_hashes[relative_path]:
                raise BundleValidationError(
                    f"web bundle digest mismatch for {relative_path}"
                )
            contents[relative_path] = content

        try:
            manifest = json.loads(contents[_EXPECTED_MANIFEST].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise BundleValidationError("the web bundle manifest is not valid UTF-8 JSON") from error
        _validate_manifest(manifest)

        assets = tuple(
            WebAsset(
                path=entry["path"],
                media_type=entry["media_type"],
                content=contents[entry["path"]],
            )
            for entry in manifest["files"]
        )
        return cls(assets=assets)

    def asset_for_request(self, request_path: str) -> WebAsset | None:
        relative_path = "index.html" if request_path in {"/", "/index.html"} else request_path.removeprefix("/")
        for asset in self.assets:
            if asset.path == relative_path:
                return asset
        return None


def _verification_contract() -> dict[str, Any]:
    try:
        raw = files("synapsys_lab").joinpath("web_bundle.json").read_text(
            encoding="utf-8"
        )
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BundleValidationError("the package web verification configuration is invalid") from error

    if not isinstance(data, dict) or set(data) != {
        "contract",
        "install_relative_directory",
        "manifest",
        "files",
    }:
        raise BundleValidationError("the package web verification shape is invalid")
    if data["contract"] != "synapsys_lab_packaged_web_bundle.v1":
        raise BundleValidationError("the package web verification contract is unsupported")
    if data["install_relative_directory"] != _EXPECTED_INSTALL_DIRECTORY:
        raise BundleValidationError("the installed web location is not approved")
    if data["manifest"] != _EXPECTED_MANIFEST or not isinstance(data["files"], list):
        raise BundleValidationError("the package web manifest configuration is invalid")

    for entry in data["files"]:
        if not isinstance(entry, dict) or set(entry) != {"path", "sha256"}:
            raise BundleValidationError("a web verification entry has an invalid shape")
        path = entry["path"]
        digest = entry["sha256"]
        if (
            not isinstance(path, str)
            or PurePosixPath(path).name != path
            or path in {"", ".", ".."}
            or not isinstance(digest, str)
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            raise BundleValidationError("a web verification entry is invalid")
    return data


def _validate_manifest(manifest: object) -> None:
    if not isinstance(manifest, dict):
        raise BundleValidationError("the web bundle manifest must be an object")
    if manifest.get("contract") != "synapsys_lab_web_bundle.v1":
        raise BundleValidationError("the web bundle manifest contract is unsupported")
    if manifest.get("bundle_version") != "1" or manifest.get("api_version") != "1":
        raise BundleValidationError("the web bundle version is incompatible")
    if manifest.get("entrypoint") != "index.html" or manifest.get("base_path") != "/":
        raise BundleValidationError("the web bundle entry point is invalid")

    entries = manifest.get("files")
    if not isinstance(entries, list) or len(entries) != len(_EXPECTED_ASSETS):
        raise BundleValidationError("the web bundle asset list is invalid")
    observed: dict[str, tuple[str, str]] = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"path", "kind", "media_type"}:
            raise BundleValidationError("a web bundle asset entry is invalid")
        observed[entry["path"]] = (entry["kind"], entry["media_type"])
    if observed != _EXPECTED_ASSETS:
        raise BundleValidationError("the web bundle assets do not match the approved contract")

    constraints = manifest.get("runtime_constraints")
    if constraints != {
        "same_origin_api_prefix": "/api/v1/",
        "remote_resources": False,
        "service_worker": False,
        "installable_browser_application": False,
        "application_gpu_api": False,
    }:
        raise BundleValidationError("the web bundle runtime constraints are invalid")


def load_installed_bundle() -> VerifiedWebBundle:
    """Locate package-owned data and verify it before the host starts."""
    try:
        bundle_root = Path(
            files("synapsys_lab").joinpath(_EXPECTED_INSTALL_DIRECTORY)
        )
    except (OSError, TypeError) as error:
        raise BundleValidationError(
            "the installed web bundle location is unavailable"
        ) from error
    return VerifiedWebBundle.from_directory(bundle_root)
