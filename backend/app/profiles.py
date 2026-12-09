"""Declarative scenario profile loader (``profiles/*.json``)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from .config import DEFAULT_PROFILE, get_settings

REQUIRED_FIELDS = (
    "id",
    "name",
    "archetype",
    "tagline",
    "primary_idp",
    "hris_source",
    "tenant_id",
    "tenant_name",
    "domain",
    "recommended_focus",
    "kpis",
    "roi_highlights",
)

PRESET_ORDER = (
    "ethena-compliance-saas",
    "helpscout-solutions-mcp",
    "doppler-secrets-onboarding",
    "lms-hris-onboarding",
)


@lru_cache(maxsize=8)
def _load(profiles_dir: str) -> tuple[dict[str, dict[str, Any]], str]:
    directory = Path(profiles_dir)
    presets: dict[str, dict[str, Any]] = {}
    default_id = DEFAULT_PROFILE
    for path in sorted(directory.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        missing = [f for f in REQUIRED_FIELDS if f not in data]
        if missing:
            raise ValueError(f"{path.name} is missing required fields: {missing}")
        if path.stem == "default":
            default_id = data.get("default_profile") or data["id"]
            continue
        presets[data["id"]] = data
    ordered = {pid: presets[pid] for pid in PRESET_ORDER if pid in presets}
    ordered.update({pid: p for pid, p in presets.items() if pid not in ordered})
    return ordered, default_id


def load_profiles() -> dict[str, dict[str, Any]]:
    return _load(str(get_settings().profiles_dir))[0]


def default_profile_id() -> str:
    env_default = get_settings().default_profile
    profiles = load_profiles()
    if env_default in profiles:
        return env_default
    return _load(str(get_settings().profiles_dir))[1]


def get_profile(profile_id: str | None) -> dict[str, Any] | None:
    pid = profile_id or default_profile_id()
    if pid == "default":
        pid = default_profile_id()
    return load_profiles().get(pid)
