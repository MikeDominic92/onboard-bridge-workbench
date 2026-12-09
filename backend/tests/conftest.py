"""Test configuration: isolated temporary SQLite database, deterministic mock mode."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="onboardbridge-tests-"))
os.environ["DATABASE_URL"] = f"sqlite:///{_TMP / 'test.db'}"
os.environ["APP_LLM_MODE"] = "mock"
os.environ["SEED"] = "20261207"
os.environ.pop("APP_DEFAULT_PROFILE", None)
os.environ.pop("CONFIDENTIALITY_EXTRA_PATTERNS", None)


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient

    from backend.app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture()
def fresh(client):
    """Reset the deterministic dataset before a test that mutates state."""
    resp = client.post("/api/demo/reset")
    assert resp.status_code == 200
    return client


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return ROOT
