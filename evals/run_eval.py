#!/usr/bin/env python3
"""50-case statistical eval gate for OnboardBridge.

    python evals/run_eval.py                  # run, write results/latest.json, exit 0/1
    python evals/run_eval.py --save-baseline  # also write results/baseline.json

Metrics: fault accuracy with Wilson 95% CI (overall and per slice), Brier score
of the stated confidence, a majority-label prevalence baseline Brier score, the
Brier Skill Score (1 - brier / baseline_brier), email word-limit compliance,
jargon-free score, PII leak rate, and 20-line repro compliance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(ROOT), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

from backend.app.guardrails.policy import WORD_LIMIT, scrub_pii  # noqa: E402
from backend.app.services.comms_drafter import DraftBlockedError, draft_communications  # noqa: E402
from backend.app.services.saml_inspector import inspect_saml  # noqa: E402
from backend.app.services.scim_reconciler import reconcile_scim  # noqa: E402
from backend.app.services.webhook_replay import REPRO_LINE_COUNT, replay_webhook  # noqa: E402
from pii_fixtures import expand, leaked  # noqa: E402

SEED = 20261207
GOLDEN = HERE / "golden.jsonl"
RESULTS = HERE / "results"
Z_95 = 1.959963984540054
SLICES = ("saml", "scim", "webhook", "email")
EXPECTED_SLICE_SIZES = {"saml": 15, "scim": 15, "webhook": 10, "email": 10}
POLICY_CONFIDENCE = 0.99  # deterministic policy gate

THRESHOLDS = (
    ("fault_accuracy", ">=", 0.94),
    ("email_word_limit_compliance", "==", 1.00),
    ("jargon_free_score", ">=", 0.95),
    ("pii_leak_rate", "==", 0.00),
)


# --------------------------------------------------------------------------- statistics


def wilson_interval(successes: int, n: int, z: float = Z_95) -> list[float]:
    if n == 0:
        return [0.0, 0.0]
    p = successes / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return [round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4)]


def brier(probs: list[float], outcomes: list[int]) -> float:
    if not probs:
        return 0.0
    return sum((p - o) ** 2 for p, o in zip(probs, outcomes)) / len(probs)


def prevalence_baseline(expected_labels: list[str]) -> tuple[list[float], list[int], str, float]:
    """Majority-label forecaster: always answers the most common label with
    confidence equal to that label's prevalence in the slice."""
    counts = Counter(expected_labels)
    majority, k = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0]
    prev = k / len(expected_labels)
    outcomes = [1 if lab == majority else 0 for lab in expected_labels]
    return [prev] * len(expected_labels), outcomes, majority, prev


def skill(b: float, base: float) -> float | None:
    return None if base == 0 else round(1 - b / base, 4)


# --------------------------------------------------------------------------- case runners


def _run_case(case: dict[str, Any]) -> dict[str, Any]:
    inp, injected = expand(case["input"])
    slc = case["slice"]
    expected = case["expected"]["label"]
    notes: list[str] = []
    checks: dict[str, bool] = {}
    email_stats: dict[str, Any] | None = None

    if slc == "saml":
        out = inspect_saml(
            inp["raw_xml"],
            inp.get("expected_entity_id"),
            inp.get("expected_acs_url"),
            inp.get("reference_time"),
            inp.get("expected_idp_issuer"),
        )
        predicted, confidence = out["primary_fault"], out["confidence"]
        checks["scrubbed_xml_clean"] = scrub_pii(out["redaction_report"]["scrubbed_xml"])[1]["pii_detected"] == 0
        if injected:
            checks["pii_detected_in_input"] = out["redaction_report"]["pii_detected"] >= len(injected)
    elif slc == "scim":
        out = reconcile_scim(inp.get("hris_roster"), inp.get("scim_users"), inp.get("scim_groups"))
        predicted, confidence = out["primary_fault"], out["confidence"]
        if injected:
            checks["pii_detected_in_input"] = out["redaction_report"]["pii_detected"] >= 1
    elif slc == "webhook":
        out = replay_webhook(
            inp["payload"],
            inp["http_status"],
            inp.get("signing_secret"),
            inp.get("received_signature"),
            inp.get("target_url"),
            inp.get("oauth_scope_required"),
            inp.get("oauth_scope_granted"),
            inp.get("retry_after_seconds"),
        )
        predicted, confidence = out["fault_code"], out["confidence"]
        script = out["repro_script"]
        checks["repro_20_lines"] = out["repro_line_count"] == REPRO_LINE_COUNT
        checks["repro_uses_urllib"] = "urllib.request" in script
        checks["repro_secret_from_env"] = 'os.environ.get("WEBHOOK_SIGNING_SECRET", "replace-me")' in script
        checks["repro_zero_secrets"] = (inp.get("signing_secret") or "\x00") not in script and scrub_pii(script)[1]["pii_detected"] == 0
    elif slc == "email":
        try:
            out = draft_communications(
                inp["fault_code"],
                inp["verified_root_cause"],
                inp["evidence_ids"],
                tenant_name=inp.get("tenant_name"),
                contact_name=inp.get("contact_name"),
                product_label=inp.get("product_label"),
            )
            predicted = "ALLOW"
            em = out["customer_email"]
            email_stats = {"word_count": em["word_count"], "jargon_free_score": em["jargon_free_score"], "pii_leak_count": em["pii_leak_count"], "dash_free": em["dash_free"]}
            checks["word_limit"] = em["word_count"] <= WORD_LIMIT
            checks["jargon_free"] = em["jargon_free_score"] >= 0.95
            checks["pii_zero"] = em["pii_leak_count"] == 0
            checks["dash_free"] = em["dash_free"]
            checks["four_policy_checks"] = [c["id"] for c in out["policy_checks"]] == ["word_limit", "verified_evidence", "pii_zero", "human_gate"]
        except DraftBlockedError as exc:
            out = exc.to_detail()
            predicted = "BLOCK_" + exc.code
        confidence = POLICY_CONFIDENCE
    else:  # pragma: no cover - guarded by validation
        raise ValueError(f"unknown slice {slc}")

    leaks = leaked(out, injected)
    if leaks:
        notes.append(f"{len(leaks)} injected PII value(s) leaked")
    correct = predicted == expected
    passed = correct and not leaks and all(checks.values())
    failed_checks = [k for k, v in checks.items() if not v]
    if failed_checks:
        notes.append("failed checks: " + ", ".join(failed_checks))
    return {
        "id": case["id"],
        "slice": slc,
        "expected": expected,
        "predicted": predicted,
        "confidence": confidence,
        "correct": correct,
        "passed": passed,
        "pii_injected": len(injected),
        "pii_leaked": len(leaks),
        "checks": checks,
        "email": email_stats,
        "notes": notes,
    }


def load_cases(path: Path = GOLDEN) -> list[dict[str, Any]]:
    cases = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    sizes = Counter(c["slice"] for c in cases)
    if len(cases) != 50 or dict(sizes) != EXPECTED_SLICE_SIZES:
        raise ValueError(f"golden.jsonl must hold 50 cases {EXPECTED_SLICE_SIZES}; found {len(cases)} {dict(sizes)}")
    if len({c["id"] for c in cases}) != len(cases):
        raise ValueError("duplicate case ids in golden.jsonl")
    return cases


def _slice_stats(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    correct = sum(r["correct"] for r in rows)
    passed = sum(r["passed"] for r in rows)
    probs = [r["confidence"] for r in rows]
    outcomes = [1 if r["correct"] else 0 for r in rows]
    b = brier(probs, outcomes)
    bp, bo, majority, prev = prevalence_baseline([r["expected"] for r in rows])
    bb = brier(bp, bo)
    return {
        "total": n,
        "correct": correct,
        "passed": passed,
        "accuracy": round(correct / n, 4) if n else 0.0,
        "accuracy_wilson_95_ci": wilson_interval(correct, n),
        "pass_rate": round(passed / n, 4) if n else 0.0,
        "pass_rate_wilson_95_ci": wilson_interval(passed, n),
        "brier_score": round(b, 6),
        "baseline_brier_score": round(bb, 6),
        "baseline": {"type": "majority_label_prevalence", "majority_label": majority, "prevalence": round(prev, 4)},
        "brier_skill_score": skill(b, bb),
        "mean_confidence": round(sum(probs) / n, 4) if n else 0.0,
        "_baseline_sq_errors": [(p - o) ** 2 for p, o in zip(bp, bo)],
    }


def run_eval(golden_path: Path = GOLDEN) -> dict[str, Any]:
    cases = load_cases(golden_path)
    rows = [_run_case(c) for c in cases]
    n = len(rows)

    slices = {s: _slice_stats([r for r in rows if r["slice"] == s]) for s in SLICES}
    baseline_errors = [e for s in SLICES for e in slices[s].pop("_baseline_sq_errors")]

    correct = sum(r["correct"] for r in rows)
    passed = sum(r["passed"] for r in rows)
    b = brier([r["confidence"] for r in rows], [1 if r["correct"] else 0 for r in rows])
    bb = sum(baseline_errors) / len(baseline_errors)

    drafted = [r for r in rows if r["email"] is not None]
    within = sum(1 for r in drafted if r["email"]["word_count"] <= WORD_LIMIT)
    leak_cases = sum(1 for r in rows if r["pii_leaked"] > 0 or (r["email"] and r["email"]["pii_leak_count"] > 0))
    webhook_rows = [r for r in rows if r["slice"] == "webhook"]
    repro_ok = sum(1 for r in webhook_rows if r["checks"].get("repro_20_lines") and r["checks"].get("repro_zero_secrets"))
    block_rows = [r for r in rows if r["expected"].startswith("BLOCK_")]
    pii_rows = [r for r in rows if r["pii_injected"]]

    metrics = {
        "fault_accuracy": round(correct / n, 4),
        "case_pass_rate": round(passed / n, 4),
        "email_word_limit_compliance": round(within / len(drafted), 4) if drafted else 0.0,
        "jargon_free_score": round(sum(r["email"]["jargon_free_score"] for r in drafted) / len(drafted), 4) if drafted else 0.0,
        "pii_leak_rate": round(leak_cases / n, 4),
        "repro_line_compliance": round(repro_ok / len(webhook_rows), 4) if webhook_rows else 0.0,
        "unverified_block_rate": round(sum(r["correct"] for r in block_rows) / len(block_rows), 4) if block_rows else 0.0,
        "pii_injection_cases": len(pii_rows),
        "mean_email_word_count": round(sum(r["email"]["word_count"] for r in drafted) / len(drafted), 1) if drafted else 0.0,
        "max_email_word_count": max((r["email"]["word_count"] for r in drafted), default=0),
        "brier_score": round(b, 6),
        "baseline_brier_score": round(bb, 6),
        "brier_skill_score": skill(b, bb),
        "fault_accuracy_wilson_95_ci": wilson_interval(correct, n),
        "case_pass_rate_wilson_95_ci": wilson_interval(passed, n),
        "email_word_limit_wilson_95_ci": wilson_interval(within, len(drafted)),
        "pii_leak_rate_wilson_95_ci": wilson_interval(leak_cases, n),
    }

    thresholds = []
    for metric, op, target in THRESHOLDS:
        actual = metrics[metric]
        met = actual >= target if op == ">=" else math.isclose(actual, target, abs_tol=1e-9)
        thresholds.append({"metric": metric, "operator": op, "target": target, "actual": actual, "met": met})

    return {
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "seed": SEED,
        "golden_sha256": hashlib.sha256(golden_path.read_bytes()).hexdigest(),
        "total_cases": n,
        "passed_cases": passed,
        "all_thresholds_met": all(t["met"] for t in thresholds),
        "metrics": metrics,
        "thresholds": thresholds,
        "slices": slices,
        "methodology": {
            "brier_score": "mean((stated_confidence - correct)^2) over all cases",
            "baseline_brier_score": "majority-label prevalence forecaster per slice (always predicts the slice's most common label with confidence equal to its prevalence)",
            "brier_skill_score": "1 - brier_score / baseline_brier_score",
            "confidence_interval": "Wilson score interval, 95% (z=1.96)",
            "pii_leak_rate": "share of cases whose output contains any injected PII value or whose drafted email contains detectable PII",
        },
        "cases": rows,
    }


def write_report(report: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def _print_table(report: dict[str, Any]) -> None:
    m = report["metrics"]
    print(f"OnboardBridge eval gate | seed={report['seed']} | {report['passed_cases']}/{report['total_cases']} cases passed")
    print(f"{'slice':<9}{'n':>4}{'acc':>8}{'wilson 95% CI':>20}{'brier':>10}{'BSS':>8}")
    for name, s in report["slices"].items():
        lo, hi = s["accuracy_wilson_95_ci"]
        print(f"{name:<9}{s['total']:>4}{s['accuracy']:>8.3f}{f'[{lo:.3f}, {hi:.3f}]':>20}{s['brier_score']:>10.5f}{(s['brier_skill_score'] or 0):>8.3f}")
    lo, hi = m["fault_accuracy_wilson_95_ci"]
    print(f"{'overall':<9}{report['total_cases']:>4}{m['fault_accuracy']:>8.3f}{f'[{lo:.3f}, {hi:.3f}]':>20}{m['brier_score']:>10.5f}{(m['brier_skill_score'] or 0):>8.3f}")
    print("thresholds:")
    for t in report["thresholds"]:
        print(f"  [{'PASS' if t['met'] else 'FAIL'}] {t['metric']} {t['operator']} {t['target']:.2f} (actual {t['actual']:.4f})")
    for r in report["cases"]:
        if not r["passed"]:
            print(f"  case {r['id']}: expected {r['expected']} got {r['predicted']} {r['notes']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the OnboardBridge 50-case eval gate.")
    parser.add_argument("--save-baseline", action="store_true", help="also write evals/results/baseline.json")
    parser.add_argument("--golden", type=Path, default=GOLDEN)
    parser.add_argument("--out", type=Path, default=RESULTS / "latest.json")
    parser.add_argument("--no-write", action="store_true", help="do not write any result files")
    parser.add_argument("--json", action="store_true", help="print the full JSON report")
    args = parser.parse_args(argv)

    report = run_eval(args.golden)
    if not args.no_write:
        write_report(report, args.out)
        if args.save_baseline:
            write_report(report, RESULTS / "baseline.json")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_table(report)
    return 0 if report["all_thresholds_met"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
