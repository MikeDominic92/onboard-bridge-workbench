#!/usr/bin/env python3
"""One-command local boot for OnboardBridge.

    python run.py            # SQLite, deterministic mock mode, http://127.0.0.1:8000
    python run.py --reset    # re-seed the synthetic dataset first

Zero API keys, zero login. Serves the built SPA from frontend/dist when present.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the OnboardBridge workbench locally.")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))
    parser.add_argument("--reset", action="store_true", help="re-seed the deterministic demo data before starting")
    args = parser.parse_args(argv)

    os.chdir(ROOT)  # keeps the relative SQLite file next to this script
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    os.environ.setdefault("APP_LLM_MODE", "mock")
    os.environ.setdefault("DATABASE_URL", "sqlite:///./onboardbridge_demo.db")
    os.environ.setdefault("SEED", "20261207")

    from backend.app.db import db_backend, session_scope, verify_receipt_chain
    from backend.app.seed import seed_database

    result = seed_database(reset=args.reset)
    with session_scope() as session:
        chain = verify_receipt_chain(session)

    url = f"http://{args.host}:{args.port}"
    spa = (ROOT / "frontend" / "dist" / "index.html").exists()
    counts = result["counts"]
    banner = [
        "",
        "  OnboardBridge  |  onboard-bridge-workbench",
        "  " + "=" * 54,
        f"  App:        {url}" + ("" if spa else "  (API only; build frontend/ for the UI)"),
        f"  API docs:   {url}/docs",
        f"  Health:     {url}/api/health",
        f"  Mode:       APP_LLM_MODE={os.environ['APP_LLM_MODE']}  |  DB={db_backend()}  |  SEED={result['seed']}",
        f"  Data:       {counts['customer_tenants']} tenants, {counts['hris_users']} HRIS users, "
        f"{counts['saml_diagnostics']} SAML, {counts['scim_sync_runs']} SCIM, {counts['webhook_deliveries']} webhooks",
        f"  Receipts:   {chain['total_receipts']} SHA-256 chained, valid={chain['valid']}",
        "  " + "=" * 54,
        "",
    ]
    print("\n".join(banner), flush=True)

    import uvicorn

    uvicorn.run("backend.app.main:app", host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
