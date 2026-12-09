#!/usr/bin/env python3
"""Seed the OnboardBridge demo database with deterministic synthetic data.

Usage:
    python scripts/seed_synthetic.py [--reset]

``seed_database`` is re-exported here so callers can ``from
scripts.seed_synthetic import seed_database``; the implementation lives in
``backend/app/seed.py`` so the API container can import it directly.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

os.environ.setdefault("APP_LLM_MODE", "mock")

from backend.app.seed import seed_database, snapshot_digest  # noqa: E402

__all__ = ["seed_database", "snapshot_digest", "main"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reset", action="store_true", help="drop and recreate every table before seeding")
    args = parser.parse_args(argv)
    if os.environ.get("DATABASE_URL", "").startswith("sqlite:///./") or "DATABASE_URL" not in os.environ:
        os.chdir(REPO_ROOT)  # keep the relative SQLite file at the repo root
    result = seed_database(reset=args.reset)
    result["digest"] = snapshot_digest()
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
