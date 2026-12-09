#!/usr/bin/env python3
"""Confidentiality CI gate.

Walks the repository and fails (exit 1) on:
  (a) any email address not on an RFC 2606 reserved domain (.invalid/.example),
  (b) secret-shaped tokens (provider API keys, GitHub tokens, AWS keys, private keys),
  (c) banned employer / AI vendor / personal-site patterns,
  (d) AI attribution footers.

Every sensitive pattern below is assembled from fragments so this file never
matches itself. Extra private patterns (for example a real employer name) can
be supplied at runtime via ``CONFIDENTIALITY_EXTRA_PATTERNS`` (comma-separated,
case-insensitive substrings) so they never have to be committed.

Usage: python scripts/check_confidentiality.py [--root PATH] [--git-log] [--quiet]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parents[1]

EXCLUDED_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
EXCLUDED_PATHS = {"frontend/dist", "e2e/playwright-report", "e2e/test-results"}
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".zip", ".gz", ".tgz", ".db", ".sqlite", ".sqlite3", ".pyc", ".mp4", ".mov", ".webm",
}
MAX_BYTES = 5 * 1024 * 1024

SAFE_EMAIL_SUFFIXES = (".invalid", ".example")
SAFE_EMAIL_DOMAINS = ("example.com", "example.net", "example.org")


def _j(*parts: str) -> str:
    return "".join(parts)


EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b")

SECRET_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("secret:provider_api_key", re.compile(_j(r"\bs", r"k-(?:[A-Za-z0-9]+-)*[A-Za-z0-9_]{16,}"))),
    ("secret:github_token", re.compile(_j(r"\b(?:gh", r"p|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}"))),
    ("secret:github_pat", re.compile(_j(r"\bgithub", r"_pat_[A-Za-z0-9_]{20,}"))),
    ("secret:aws_access_key", re.compile(_j(r"\b(?:AK", r"IA|AS", r"IA)[0-9A-Z]{16}\b"))),
    ("secret:slack_token", re.compile(_j(r"\bxo", r"x[abprs]-[A-Za-z0-9-]{10,}"))),
    ("secret:private_key", re.compile(_j("-----BEGIN ", r"(?:[A-Z]+ )*", "PRIVATE ", "KEY-----"))),
    ("secret:webhook_secret", re.compile(_j(r"\bwhs", r"ec_(?!demo_)[A-Za-z0-9_]{8,}"))),
]

BANNED_SUBSTRINGS: list[tuple[str, str]] = [
    # AI vendors: the product is provider-neutral and must not name one.
    ("banned:ai_vendor", _j("open", "ai")),
    ("banned:ai_vendor", _j("anth", "ropic")),
    ("banned:ai_vendor", _j("chat", "gpt")),
    # Personal-site hosts that would reveal a hidden personal URL.
    ("banned:personal_site", _j("netlify", ".app")),
    ("banned:personal_site", _j("vercel", ".app")),
    ("banned:personal_site", _j("github", ".io")),
    ("banned:personal_site", _j("linkedin", ".com/in/")),
    ("banned:personal_site", _j("about", ".me/")),
    ("banned:personal_site", _j("notion", ".site")),
    ("banned:personal_site", _j("pages", ".dev")),
]

ATTRIBUTION_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("attribution:co_authored", re.compile(_j(r"co-authored", r"-by:\s*[^\n]*\b(?:clau", r"de|gpt|copilot|gemini|assistant)\b"), re.IGNORECASE)),
    ("attribution:generated_by", re.compile(_j(r"generated\s+(?:by|with)\s+\[?(?:clau", r"de|chat", r"gpt|copilot|gemini|an\s+ai)\b"), re.IGNORECASE)),
    ("attribution:robot_footer", re.compile(_j("\U0001F916", r"\s*generated"), re.IGNORECASE)),
]


def extra_patterns() -> list[tuple[str, str]]:
    raw = os.environ.get("CONFIDENTIALITY_EXTRA_PATTERNS", "")
    return [("banned:private_pattern", p.strip()) for p in raw.split(",") if p.strip()]


def is_safe_domain(domain: str) -> bool:
    d = domain.lower().rstrip(".")
    return d.endswith(SAFE_EMAIL_SUFFIXES) or any(d == s or d.endswith("." + s) for s in SAFE_EMAIL_DOMAINS)


def mask(value: str) -> str:
    value = value.strip()
    if len(value) <= 6:
        return value[:1] + "***"
    return value[:4] + "***" + value[-2:]


def scan_text(text: str, rel: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    banned = BANNED_SUBSTRINGS + extra_patterns()
    for lineno, line in enumerate(text.splitlines(), start=1):
        for m in EMAIL_RE.finditer(line):
            if not is_safe_domain(m.group(1)):
                findings.append({"file": rel, "line": lineno, "rule": "email:non_rfc2606", "match": mask(m.group(0))})
        for rule, pattern in SECRET_RULES:
            for m in pattern.finditer(line):
                findings.append({"file": rel, "line": lineno, "rule": rule, "match": mask(m.group(0))})
        low = line.lower()
        for rule, needle in banned:
            if needle.lower() in low:
                findings.append({"file": rel, "line": lineno, "rule": rule, "match": mask(needle)})
        for rule, pattern in ATTRIBUTION_RULES:
            for m in pattern.finditer(line):
                findings.append({"file": rel, "line": lineno, "rule": rule, "match": mask(m.group(0))})
    return findings


def iter_files(root: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        keep = []
        for d in dirnames:
            rel = f"{rel_dir}/{d}" if rel_dir != "." else d
            if d in EXCLUDED_DIRS or rel in EXCLUDED_PATHS:
                continue
            keep.append(d)
        dirnames[:] = sorted(keep)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.suffix.lower() in BINARY_EXTS:
                continue
            yield path


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None  # binary
    return data.decode("utf-8", errors="replace")


def scan_repo(root: Path = ROOT, include_git_log: bool = False) -> dict[str, object]:
    root = root.resolve()
    findings: list[dict[str, object]] = []
    scanned = 0
    for path in iter_files(root):
        text = read_text(path)
        if text is None:
            continue
        scanned += 1
        findings.extend(scan_text(text, path.relative_to(root).as_posix()))
    if include_git_log:
        try:
            log = subprocess.run(["git", "-C", str(root), "log", "--format=%H%n%B"], capture_output=True, text=True, check=True).stdout
            findings.extend(scan_text(log, "git-log"))
        except (OSError, subprocess.CalledProcessError):
            pass
    by_rule: dict[str, int] = {}
    for f in findings:
        by_rule[str(f["rule"])] = by_rule.get(str(f["rule"]), 0) + 1
    return {
        "ok": not findings,
        "root": root.name,
        "files_scanned": scanned,
        "leaks_found": len(findings),
        "by_rule": dict(sorted(by_rule.items())),
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail on confidentiality leaks.")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--git-log", action="store_true", help="also scan commit messages")
    parser.add_argument("--quiet", action="store_true", help="print only the summary counts")
    args = parser.parse_args(argv)
    report = scan_repo(args.root, include_git_log=args.git_log)
    if args.quiet:
        report = {k: v for k, v in report.items() if k != "findings"}
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
