"""Runtime configuration for OnboardBridge.

Every setting has a safe offline default so the app boots with zero keys:
``APP_LLM_MODE=mock``, a local SQLite file, and the frozen demo seed.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

SERVICE_NAME = "onboard-bridge-workbench"
VERSION = "1.0.0"
DEFAULT_SEED = 20261207
DEFAULT_DATABASE_URL = "sqlite:///./onboardbridge_demo.db"
DEFAULT_PROFILE = "ethena-compliance-saas"

# Fixed reference clock for every synthetic trace so diagnostics are reproducible.
DEMO_REFERENCE_TIME = "2026-12-07T15:00:00Z"


@dataclass(frozen=True)
class Settings:
    app_env: str
    llm_mode: str
    default_profile: str
    database_url: str
    seed: int
    profiles_dir: Path
    evals_dir: Path
    frontend_dist: Path


def get_settings() -> Settings:
    """Read settings from the environment on every call (cheap, test friendly)."""
    return Settings(
        app_env=os.environ.get("APP_ENV", "development"),
        llm_mode=os.environ.get("APP_LLM_MODE", "mock") or "mock",
        default_profile=os.environ.get("APP_DEFAULT_PROFILE", DEFAULT_PROFILE) or DEFAULT_PROFILE,
        database_url=os.environ.get("DATABASE_URL", DEFAULT_DATABASE_URL) or DEFAULT_DATABASE_URL,
        seed=int(os.environ.get("SEED", str(DEFAULT_SEED)) or DEFAULT_SEED),
        profiles_dir=Path(os.environ.get("PROFILES_DIR", str(REPO_ROOT / "profiles"))),
        evals_dir=Path(os.environ.get("EVALS_DIR", str(REPO_ROOT / "evals"))),
        frontend_dist=Path(os.environ.get("FRONTEND_DIST", str(REPO_ROOT / "frontend" / "dist"))),
    )
