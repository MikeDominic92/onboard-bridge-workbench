#!/usr/bin/env python3
"""Anti-slop copy and design gate.

    python scripts/anti_slop_check.py [--dist frontend/dist]

Scans every git-tracked text file plus the built frontend/dist for:
  * template and fake-demo tells (a summary card heading, a preview badge, a pulse utility)
  * internal job-hunt labels (rank and tier numbers, list nicknames)
  * the copy cliche denylist (see RULES below; tokens are assembled from fragments)
  * retired font families
  * punctuation dashes (em, en, spaced hyphen) in README.md, docs/, the HTML title, and SVG text

Two exemptions, both mechanical rather than editorial:
  * The verb in the cliche list doubles as a CSS property and DOM API name. In stylesheet and script files it is matched
    only when it reads as prose (not followed by ":", "=", "(", a quote, or "-origin"/"-box").
  * Guard files that must spell a banned token to assert its absence (this script, the pytest SVG
    assertion) are skipped for that token only.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINARY = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".zip", ".gz", ".db", ".pyc"}
CODE = {".css", ".js", ".mjs", ".ts", ".tsx", ".py", ".json"}

def _j(*parts: str) -> str:
    """Assemble denylist tokens from fragments so this file never matches its own patterns."""
    return "".join(parts)


RULES: list[tuple[str, re.Pattern[str]]] = [
    ("at_a_glance", re.compile(_j("at a gl", "ance"), re.I)),
    ("static_preview", re.compile(_j("static pre", "view"), re.I)),
    ("animate_pulse", re.compile(_j("animate", "-pulse"), re.I)),
    ("rank", re.compile(_j("ran", r"k\s*#\s*\d"), re.I)),
    ("tier", re.compile(_j(r"\bti", r"er\s*[12]\b"), re.I)),
    ("list_label_a", re.compile(_j(r"\bdre", "am"), re.I)),
    ("list_label_b", re.compile(_j("back", "up"), re.I)),
    (
        "cliche",
        re.compile(
            _j(r"\b(", "sea", r"mless(ly)?|", "rob", r"ust(ness)?|", "cutting", "-edge|", "lever", r"ag(e|es|ed|ing)|", "empo", r"wer\w*|", "unlea", r"sh\w*|", "superch", r"arg\w*|", "command ", r"center)\b"),
            re.I,
        ),
    ),
    ("font_inter", re.compile(_j(r"\bIn", r"ter\b"))),
    ("font_retired", re.compile(_j("plus", "[ -]jak", "arta|ibm", "[ -]pl", "ex"), re.I)),
]
TRANSFORM = re.compile(_j(r"\btrans", r"form(s|ed|ing|ation|ative)?\b"), re.I)
_TF = _j("trans", "form")
TRANSFORM_CODE_OK = re.compile(rf"\.{_TF}\b|\b{_TF}(?:\s*[:=(]|[`\"']|-origin|-box|\s*\|)|text-{_TF}|`{_TF}`", re.I)
DASH = re.compile(r"[—–]| - ")

GUARD_FILES: dict[str, set[str]] = {
    "scripts/anti_slop_check.py": {r for r, _ in RULES} | {"cliche_verb", "dash"},
    "backend/tests/test_api_and_services.py": {"font_inter"},  # asserts the SVG never names that font
}


def tracked_files() -> list[Path]:
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [ROOT / p for p in out.splitlines() if p and not p.endswith("package-lock.json")]


def dash_scope(rel: str) -> bool:
    return rel == "README.md" or rel.startswith("docs/") or rel.endswith(".svg") or rel.endswith("index.html")


def scan(path: Path, rel: str) -> list[dict[str, object]]:
    if path.suffix.lower() in BINARY or not path.is_file():
        return []
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return []
    skip = GUARD_FILES.get(rel, set())
    findings: list[dict[str, object]] = []
    in_fence = False
    for n, line in enumerate(text.splitlines(), 1):
        for rule, pat in RULES:
            if rule not in skip and pat.search(line):
                findings.append({"file": rel, "line": n, "rule": rule, "text": line.strip()[:120]})
        if "cliche_verb" not in skip:
            for m in TRANSFORM.finditer(line):
                if path.suffix in CODE or path.suffix == ".svg" or rel.startswith("frontend/dist/"):
                    window = line[max(0, m.start() - 6) : m.end() + 8]
                    if TRANSFORM_CODE_OK.search(window):
                        continue
                findings.append({"file": rel, "line": n, "rule": "cliche_verb", "text": line.strip()[:120]})
        if "dash" not in skip and dash_scope(rel):
            stripped = line.strip()
            if stripped.startswith("```"):
                in_fence = not in_fence
            body = stripped[2:] if stripped.startswith("- ") else stripped
            if rel.endswith("index.html") and "<title>" not in line:
                continue
            if not in_fence and DASH.search(body):
                findings.append({"file": rel, "line": n, "rule": "dash", "text": stripped[:120]})
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dist", default="frontend/dist")
    args = ap.parse_args(argv)
    findings: list[dict[str, object]] = []
    files = tracked_files()
    for p in files:
        findings += scan(p, p.relative_to(ROOT).as_posix())
    dist = ROOT / args.dist
    dist_files = [p for p in dist.rglob("*") if p.is_file()] if dist.exists() else []
    for p in dist_files:
        findings += scan(p, p.relative_to(ROOT).as_posix())
    maps = [p.relative_to(ROOT).as_posix() for p in dist_files if p.suffix == ".map"]
    for m in maps:
        findings.append({"file": m, "line": 0, "rule": "sourcemap", "text": "sourcemap shipped in dist"})
    report = {"ok": not findings, "files_scanned": len(files) + len(dist_files), "dist_scanned": dist.exists(), "findings": findings}
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
