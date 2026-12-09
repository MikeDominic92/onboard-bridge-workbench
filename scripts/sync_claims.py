#!/usr/bin/env python3
"""Single source of truth for every number OnboardBridge publishes.

    python scripts/sync_claims.py           # rewrite claims.json + the README metrics block
    python scripts/sync_claims.py --check   # exit 1 if either has drifted
    python scripts/sync_claims.py --check --latest /tmp/eval.json   # against a fresh eval run

claims.json is derived from evals/results/latest.json (the eval gate output) plus a fixed
production proof anchor. The README block between <!-- metrics:start --> and
<!-- metrics:end --> is rendered from claims.json, and the UI reads the same file at build time
and stamps each value onto a data-claim attribute. pytest (test_claims_parity) and Playwright
assert all three agree byte for byte.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLAIMS = ROOT / "claims.json"
LATEST = ROOT / "evals" / "results" / "latest.json"
README = ROOT / "README.md"
START = "<!-- metrics:start -->"
END = "<!-- metrics:end -->"

# Production operations proof anchor (measured outside this repo; restated verbatim everywhere).
PROOF_ANCHOR = {
    "live_b2b_tickets": 122,
    "monthly_throughput_multiple": 5,
    "zero_edit_rate": 0.47,
    "reopened_tickets": 3,
    "kb_pages": 942,
    "audit_receipts": 231,
    "eval_lab_runs": 1170,
    "eval_lab_bss": 0.708,
}


def build_claims(latest: dict) -> dict:
    m = latest["metrics"]
    ci = m["fault_accuracy_wilson_95_ci"]
    passed, total = latest["passed_cases"], latest["total_cases"]
    return {
        "schema": "onboardbridge.claims.v1",
        "seed": latest["seed"],
        "source": "evals/results/latest.json",
        "golden_sha256": latest["golden_sha256"],
        "eval": {
            "total_cases": total,
            "passed_cases": passed,
            "all_thresholds_met": latest["all_thresholds_met"],
            "fault_accuracy": m["fault_accuracy"],
            "fault_accuracy_wilson_95_ci": ci,
            "email_word_limit_compliance": m["email_word_limit_compliance"],
            "jargon_free_score": m["jargon_free_score"],
            "pii_leak_rate": m["pii_leak_rate"],
            "brier_skill_score": m["brier_skill_score"],
        },
        "display": {
            "eval_pass": f"{passed}/{total}",
            "fault_accuracy": f"{m['fault_accuracy'] * 100:.0f}%",
            "fault_accuracy_ci": f"{ci[0]:.3f} to {ci[1]:.3f}",
            "email_word_limit": f"{m['email_word_limit_compliance'] * 100:.0f}%",
            "jargon_free": f"{m['jargon_free_score'] * 100:.0f}%",
            "pii_leak_rate": f"{m['pii_leak_rate'] * 100:.2f}%",
            "brier_skill_score": f"{m['brier_skill_score']:.3f}",
        },
        "proof_anchor": PROOF_ANCHOR,
    }


def render_metrics_block(claims: dict) -> str:
    d = claims["display"]
    rows = [
        ("Golden eval cases passed", d["eval_pass"], "all 50"),
        ("Fault classification accuracy", d["fault_accuracy"], ">= 94%"),
        ("Fault accuracy Wilson 95% CI", d["fault_accuracy_ci"], "reported"),
        ("Customer emails under 150 words", d["email_word_limit"], "100%"),
        ("Jargon-free score", d["jargon_free"], ">= 95%"),
        ("PII leak rate", d["pii_leak_rate"], "0.00%"),
        ("Brier skill score", d["brier_skill_score"], "reported"),
    ]
    lines = [START, "| Metric | Value | Gate |", "|:--|--:|:--|"]
    lines += [f"| {a} | {b} | {c} |" for a, b, c in rows]
    lines.append(f"<sub>Source: `claims.json` from `evals/results/latest.json` · seed {claims['seed']} · golden set sha256 `{claims['golden_sha256'][:12]}`</sub>")
    lines.append(END)
    return "\n".join(lines)


def claims_text(claims: dict) -> str:
    return json.dumps(claims, indent=2) + "\n"


def readout(latest_path: Path = LATEST) -> tuple[dict, str, str]:
    latest = json.loads(latest_path.read_text())
    claims = build_claims(latest)
    return claims, claims_text(claims), render_metrics_block(claims)


def readme_block(text: str) -> str | None:
    if START not in text or END not in text:
        return None
    return text[text.index(START) : text.index(END) + len(END)]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--latest", type=Path, default=LATEST, help="eval output to derive claims from (CI passes a fresh run)")
    args = ap.parse_args(argv)
    _, ctext, block = readout(args.latest)
    readme = README.read_text()
    current = readme_block(readme)
    if args.check:
        ok = CLAIMS.exists() and CLAIMS.read_text() == ctext and current == block
        print(json.dumps({"claims_in_sync": ok}))
        return 0 if ok else 1
    CLAIMS.write_text(ctext)
    if current is not None:
        README.write_text(readme.replace(current, block))
    print(json.dumps({"claims_written": str(CLAIMS.relative_to(ROOT)), "readme_block": current is not None}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
