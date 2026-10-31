"""Validated immutable runtime defaults and private-state location rules."""

from __future__ import annotations

from dataclasses import dataclass
from importlib.resources import files
import json
import os
from pathlib import Path
from typing import Mapping


@dataclass(frozen=True, slots=True)
class RuntimeConfig:
    bind_host: str
    port: int
    data_directory: str
    database_filename: str
    status_api_version: str

    def state_path(
        self,
        environ: Mapping[str, str] | None = None,
        home: Path | None = None,
    ) -> Path:
        environment = os.environ if environ is None else environ
        configured_base = environment.get("XDG_DATA_HOME", "")
        candidate = Path(configured_base) if configured_base else None
        if candidate is not None and candidate.is_absolute():
            base = candidate
        else:
            base = (Path.home() if home is None else home) / ".local" / "share"
        return base / self.data_directory / self.database_filename


def _safe_leaf(value: object, field: str) -> str:
    if not isinstance(value, str) or not value or Path(value).name != value:
        raise ValueError(f"{field} must be one non-empty path segment")
    if value in {".", ".."}:
        raise ValueError(f"{field} is not a safe path segment")
    return value


def load_defaults() -> RuntimeConfig:
    raw = files("synapsys_lab").joinpath("defaults.json").read_text(encoding="utf-8")
    data = json.loads(raw)
    expected = {
        "bind_host",
        "port",
        "data_directory",
        "database_filename",
        "status_api_version",
    }
    if set(data) != expected:
        raise ValueError("defaults.json has an unexpected shape")
    if data["bind_host"] != "127.0.0.1":
        raise ValueError("the application host must be fixed to IPv4 loopback")
    port = data["port"]
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be an integer from 1 through 65535")
    if data["status_api_version"] != "1":
        raise ValueError("unsupported status API version")
    return RuntimeConfig(
        bind_host="127.0.0.1",
        port=port,
        data_directory=_safe_leaf(data["data_directory"], "data_directory"),
        database_filename=_safe_leaf(data["database_filename"], "database_filename"),
        status_api_version="1",
    )


DEFAULT_CONFIG = load_defaults()
