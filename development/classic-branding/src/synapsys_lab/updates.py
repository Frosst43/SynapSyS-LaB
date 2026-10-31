"""Immutable migration definitions bundled with SynapSyS-Lab."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from types import MappingProxyType
from typing import Mapping


_RESERVED_METADATA_KEYS = {"private_schema_version", "product_name"}


@dataclass(frozen=True, slots=True)
class MigrationPlan:
    migration_id: str
    from_schema_version: int
    to_schema_version: int
    metadata_updates: tuple[tuple[str, str], ...]
    description: str

    @property
    def plan_identity(self) -> str:
        payload = {
            "description": self.description,
            "from_schema_version": self.from_schema_version,
            "metadata_updates": [list(item) for item in self.metadata_updates],
            "migration_id": self.migration_id,
            "to_schema_version": self.to_schema_version,
        }
        canonical = json.dumps(
            payload,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()


def validate_plan(plan: MigrationPlan) -> tuple[str, ...]:
    diagnostics: list[str] = []
    allowed_identifier = set("abcdefghijklmnopqrstuvwxyz0123456789-")
    if (
        not plan.migration_id
        or len(plan.migration_id) > 80
        or any(character not in allowed_identifier for character in plan.migration_id)
    ):
        diagnostics.append("migration_identifier_invalid")
    if plan.from_schema_version < 1:
        diagnostics.append("source_schema_version_invalid")
    if plan.to_schema_version != plan.from_schema_version + 1:
        diagnostics.append("schema_transition_not_sequential")
    if not plan.description.strip():
        diagnostics.append("description_missing")

    seen_keys: set[str] = set()
    for key, value in plan.metadata_updates:
        if not key or key in _RESERVED_METADATA_KEYS:
            diagnostics.append("metadata_key_prohibited")
        elif key in seen_keys:
            diagnostics.append("metadata_key_duplicated")
        if not isinstance(value, str) or len(value) > 1024:
            diagnostics.append("metadata_value_invalid")
        seen_keys.add(key)
    return tuple(sorted(set(diagnostics)))


_PLANS: Mapping[str, MigrationPlan] = MappingProxyType(
    {
        "foundation-v1-to-v2": MigrationPlan(
            migration_id="foundation-v1-to-v2",
            from_schema_version=1,
            to_schema_version=2,
            metadata_updates=(("foundation_level", "v0.0-safe-update"),),
            description="Advance the private schema marker while preserving private records.",
        ),
        "invalid-schema-jump-v1-to-v3": MigrationPlan(
            migration_id="invalid-schema-jump-v1-to-v3",
            from_schema_version=1,
            to_schema_version=3,
            metadata_updates=(),
            description="Packaged rejection fixture for a non-sequential schema transition.",
        ),
    }
)


def get_packaged_plan(migration_id: object) -> MigrationPlan | None:
    if not isinstance(migration_id, str):
        return None
    return _PLANS.get(migration_id)


def packaged_plan_ids() -> tuple[str, ...]:
    return tuple(sorted(_PLANS))
