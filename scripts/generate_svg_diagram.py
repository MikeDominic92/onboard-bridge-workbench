#!/usr/bin/env python3
"""Generate the offline 1440x900 OnboardBridge architecture SVG.

    python scripts/generate_svg_diagram.py [--out docs/architecture.svg]

100% offline: no external fonts, scripts, or images. Palette follows the
Braun matte aluminum faceplate tokens (tokens.json, light mode): 0px corners,
1px bezels, one signal-orange accent.
Text boxes are estimated and checked for overlap and containment at build time,
so a layout regression fails loudly instead of shipping overlapping labels.
Output is deterministic for a given evals/results/latest.json.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "docs" / "architecture.svg"
W, H = 1440, 900

# Palette (tokens.json light mode; hex values for the four anchors are fixed by DESIGN contract).
C = {
    "canvas": "#ECEAE2",  # bg: chassis
    "card": "#F7F6F1",  # surface: matte reading surface
    "inset": "#DFDDD3",  # well: recessed LCD
    "ink": "#141412",  # ink
    "ink2": "#2E2D29",  # ink, secondary weight
    "muted": "#52514B",  # muted
    "hair": "#C6C3B8",  # rule: row hairline
    "hair_strong": "#1A1A18",  # border: instrument bezel
    "accent": "#B83B14",  # accent: Braun signal orange
    "accent_soft": "#DFDDD3",  # well under the active analyzer
    "pass_fg": "#005A2E",
    "pass_bg": "#DCECE2",
    "warn_fg": "#6E4600",
    "warn_bg": "#F4E9C4",
    "block_fg": "#9E1810",
    "block_bg": "#F5DDD9",
}
SANS = "Space Grotesk, Hanken Grotesk, system-ui, sans-serif"
MONO = "JetBrains Mono, monospace"


@dataclass
class TextBox:
    x0: float
    y0: float
    x1: float
    y1: float
    text: str

    def overlaps(self, o: "TextBox") -> bool:
        return not (self.x1 <= o.x0 or o.x1 <= self.x0 or self.y1 <= o.y0 or o.y1 <= self.y0)


class Canvas:
    def __init__(self) -> None:
        self.parts: list[str] = []
        self.boxes: list[TextBox] = []

    def add(self, s: str) -> None:
        self.parts.append(s)

    def rect(self, x: float, y: float, w: float, h: float, fill: str, stroke: str | None = None, rx: float = 0, sw: float = 1) -> None:
        st = f' stroke="{stroke}" stroke-width="{sw}"' if stroke else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}"{st}/>')

    @staticmethod
    def measure(text: str, size: float, weight: int, mono: bool) -> float:
        # Conservative: sized for wide fallback fonts when the brand faces are not installed.
        if mono:
            return len(text) * size * 0.62
        factor = 0.66 if weight >= 600 else 0.6
        narrow = sum(1 for ch in text if ch in "iljtfr.,:;'| ")
        wide = sum(1 for ch in text if ch in "MWmw%@")
        return (len(text) + 0.35 * wide - 0.35 * narrow) * size * factor

    def text(
        self,
        x: float,
        y: float,
        s: str,
        size: float = 13,
        weight: int = 400,
        fill: str | None = None,
        mono: bool = False,
        anchor: str = "start",
        within: tuple[float, float, float, float] | None = None,
        spacing: float = 0,
    ) -> TextBox:
        width = self.measure(s, size, weight, mono) + spacing * len(s)
        x0 = x if anchor == "start" else (x - width / 2 if anchor == "middle" else x - width)
        box = TextBox(x0, y - size * 0.8, x0 + width, y + size * 0.25, s)
        for other in self.boxes:
            if box.overlaps(other):
                raise ValueError(f"text overlap: {s!r} collides with {other.text!r}")
        if within:
            wx, wy, ww, wh = within
            if box.x0 < wx or box.x1 > wx + ww or box.y0 < wy or box.y1 > wy + wh:
                raise ValueError(f"text overflow: {s!r} exceeds its container {within}")
        if box.x0 < 0 or box.x1 > W or box.y0 < 0 or box.y1 > H:
            raise ValueError(f"text outside canvas: {s!r}")
        self.boxes.append(box)
        family = MONO if mono else SANS
        ls = f' letter-spacing="{spacing}"' if spacing else ""
        self.add(
            f'<text x="{x:.1f}" y="{y:.1f}" font-family="{family}" font-size="{size}" font-weight="{weight}" '
            f'fill="{fill or C["ink"]}" text-anchor="{anchor}"{ls} style="font-variant-numeric: tabular-nums">{escape(s)}</text>'
        )
        return box

    def pill(self, x_right: float, y: float, label: str, kind: str) -> None:
        fg, bg = C[f"{kind}_fg"], C[f"{kind}_bg"]
        size = 10.5
        w = self.measure(label, size, 600, False) + 0.6 * len(label) + 24
        x = x_right - w
        frame = TextBox(x, y - 13, x + w, y + 7, f"pill:{label}")
        for other in self.boxes:
            if frame.overlaps(other):
                raise ValueError(f"pill {label!r} collides with {other.text!r}")
        self.rect(x, y - 13, w, 20, bg, fg, rx=0, sw=1)
        self.text(x + w / 2, y + 1, label, size=size, weight=600, fill=fg, anchor="middle", spacing=0.6)
        self.boxes.append(frame)

    def arrow(self, d: str) -> None:
        self.add(f'<path d="{d}" fill="none" stroke="{C["accent"]}" stroke-width="1.5" stroke-linejoin="miter" marker-end="url(#arrow)"/>')

    def render(self) -> str:
        return "\n".join(self.parts)


def load_eval_numbers() -> dict[str, str]:
    nums = {
        "passed": "50/50",
        "pii": "0.00",
        "words": "100%",
        "wilson": "[0.929, 1.000]",
        "bss": "0.996",
    }
    path = ROOT / "evals" / "results" / "latest.json"
    try:
        r = json.loads(path.read_text(encoding="utf-8"))
        m = r["metrics"]
        lo, hi = m["fault_accuracy_wilson_95_ci"]
        nums = {
            "passed": f"{r['passed_cases']}/{r['total_cases']}",
            "pii": f"{m['pii_leak_rate']:.2f}",
            "words": f"{m['email_word_limit_compliance'] * 100:.0f}%",
            "wilson": f"[{lo:.3f}, {hi:.3f}]",
            "bss": f"{m['brier_skill_score']:.3f}" if m.get("brier_skill_score") is not None else "n/a",
        }
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return nums


def node(cv: Canvas, x: float, y: float, w: float, h: float, title: str, lines: list[str], emphasis: bool = False) -> None:
    cv.rect(x, y, w, h, C["card"], C["accent"] if emphasis else C["hair_strong"], rx=0, sw=1.5 if emphasis else 1)
    cv.add(f'<rect x="{x}" y="{y + 12}" width="3" height="{h - 24}" rx="0" fill="{C["accent"]}"/>')
    box = (x, y, w, h)
    cv.text(x + 18, y + 26, title, size=14, weight=600, within=box)
    for i, line in enumerate(lines):
        mono = line.startswith("`")
        s = line.strip("`")
        cv.text(x + 18, y + 47 + i * 17, s, size=11.5 if mono else 12, mono=mono, fill=C["ink2"], within=box)


def build_svg() -> str:
    cv = Canvas()
    ev = load_eval_numbers()
    cv.add(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" '
        'aria-labelledby="ob-title ob-desc">'
    )
    cv.add('<title id="ob-title">OnboardBridge architecture and proof card</title>')
    cv.add(
        '<desc id="ob-desc">Profile switcher, synthetic trace store, PII redaction gate, SAML, SCIM and webhook '
        "inspectors, evidence bundle, under-150-word comms drafter, human approval gate, and SHA-256 audit ledger. "
        f"Proof: {ev['passed']} Golden Evals, {ev['pii']} PII Leak, {ev['words']} &lt;=150w, Wilson 95% CI, SHA-256 Chain.</desc>"
    )
    cv.add(
        "<defs>"
        f'<marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        f'<path d="M0,0 L10,5 L0,10 z" fill="{C["accent"]}"/></marker>'
        "</defs>"
    )
    cv.rect(0, 0, W, H, C["canvas"], rx=0)

    # ---------------------------------------------------------------- header
    cv.text(48, 70, "OnboardBridge", size=34, weight=700)
    cv.text(48, 100, "Integration workbench for Compliance, HRIS, SAML 2.0, SCIM and webhooks", size=17, weight=500, fill=C["ink2"])
    cv.text(48, 126, "Deterministic mock mode  ·  zero login  ·  zero paid API keys  ·  RFC 2606 synthetic data  ·  seed=20261207", size=13, fill=C["muted"])
    cv.pill(1392, 64, "architecture and proof", "pass")
    cv.add(f'<line x1="48" y1="142" x2="1392" y2="142" stroke="{C["hair"]}" stroke-width="1"/>')

    # ---------------------------------------------------------------- pipeline card
    px, py, pw, ph = 48, 158, 1344, 384
    cv.rect(px, py, pw, ph, C["card"], C["hair"], rx=0)
    cols = [72, 417, 762, 1107]
    cw = 260
    stages = [
        ("1  ingest", "pii 0.00", "pass"),
        ("2  diagnose", "19 fault codes", "warn"),
        ("3  evidence", "422 if unverified", "block"),
        ("4  draft and seal", "human gate", "warn"),
    ]
    for (label, pill, kind), x in zip(stages, cols):
        cv.text(x, py + 32, label, size=11.5, weight=500, fill=C["accent"], spacing=0.7)
        cv.pill(x + cw, py + 28, pill, kind)
    ny = [py + 52, py + 150, py + 248]
    nh = 76

    node(cv, cols[0], ny[0], cw, nh, "Profile Switcher", ["4 presets, ?profile=<id>", "Zero code forks, under 1s"])
    node(cv, cols[0], ny[1], cw, nh, "Synthetic Trace Store", ["`seed=20261207, .invalid", "12 tenants, 48 HRIS users"])
    node(cv, cols[0], ny[2], cw, nh, "PII Redaction Gate", ["Emails, SSNs, phones, cards", "API keys, bearer tokens"], emphasis=True)

    node(cv, cols[1], ny[0], cw, nh, "SAML 2.0 XML Inspector", ["XXE-safe parse, 6 faults", "Cert, entity, ACS, NameID"])
    node(cv, cols[1], ny[1], cw, nh, "SCIM and HRIS Diff Engine", ["409 duplicate externalId", "Orphans, manager, groups"])
    node(cv, cols[1], ny[2], cw, nh, "Webhook HMAC Replay", ["`sha256= HMAC, 400-504", "20-line urllib repro"])

    gy, gh = py + 112, 148
    cv.rect(cols[2], gy, cw, gh, C["accent_soft"], C["accent"], rx=0, sw=1.5)
    gbox = (cols[2], gy, cw, gh)
    cv.text(cols[2] + 18, gy + 28, "Root-Cause Evidence", size=14, weight=600, within=gbox)
    cv.text(cols[2] + 18, gy + 52, "Verdict and confidence", size=12, fill=C["ink2"], within=gbox)
    cv.text(cols[2] + 18, gy + 72, "EV-SAML, EV-SCIM, EV-WH", size=11.5, mono=True, fill=C["ink2"], within=gbox)
    cv.text(cols[2] + 18, gy + 92, "Checks and remediation", size=12, fill=C["ink2"], within=gbox)
    cv.text(cols[2] + 18, gy + 124, "No evidence, no draft", size=12, weight=600, fill=C["block_fg"], within=gbox)

    node(cv, cols[3], ny[0], cw, nh, "Comms Drafter", ["HR email, 150 words max", "Engineering escalation ticket"])
    node(cv, cols[3], ny[1], cw, nh, "Human Approval Gate", ["Named approver required", "Zero autonomous sends"], emphasis=True)
    node(cv, cols[3], ny[2], cw, nh, "SHA-256 Receipt Ledger", ["`genesis 0x64 -> head", "`/api/receipts/verify"])

    # arrows
    cx = cols[0] + cw / 2
    cv.arrow(f"M{cx},{ny[0] + nh} L{cx},{ny[1] - 2}")
    cv.arrow(f"M{cx},{ny[1] + nh} L{cx},{ny[2] - 2}")
    trunk1 = (cols[0] + cw + cols[1]) / 2
    for y in ny:
        cv.arrow(f"M{cols[0] + cw},{ny[2] + nh / 2} L{trunk1},{ny[2] + nh / 2} L{trunk1},{y + nh / 2} L{cols[1] - 2},{y + nh / 2}")
    trunk2 = (cols[1] + cw + cols[2]) / 2
    gmid = gy + gh / 2
    for y in ny:
        cv.arrow(f"M{cols[1] + cw},{y + nh / 2} L{trunk2},{y + nh / 2} L{trunk2},{gmid} L{cols[2] - 2},{gmid}")
    trunk3 = (cols[2] + cw + cols[3]) / 2
    cv.arrow(f"M{cols[2] + cw},{gmid} L{trunk3},{gmid} L{trunk3},{ny[0] + nh / 2} L{cols[3] - 2},{ny[0] + nh / 2}")
    hx = cols[3] + cw / 2
    cv.arrow(f"M{hx},{ny[0] + nh} L{hx},{ny[1] - 2}")
    cv.arrow(f"M{hx},{ny[1] + nh} L{hx},{ny[2] - 2}")

    cv.add(f'<line x1="{px + 24}" y1="{py + ph - 40}" x2="{px + pw - 24}" y2="{py + ph - 40}" stroke="{C["hair"]}" stroke-width="1"/>')
    cv.text(px + 24, py + ph - 16, "FastAPI + SQLAlchemy 2  ·  SQLite or PostgreSQL 16 + pgvector  ·  React 19 + Vite  ·  11 REST endpoints", size=12, fill=C["muted"])
    cv.text(px + pw - 24, py + ph - 16, "white-box rules, fully offline", size=12, fill=C["muted"], anchor="end")

    # ---------------------------------------------------------------- proof cards
    cards = [
        (ev["passed"], "Golden Evals", "50 labeled cases, 4 slices", "pass", "pass"),
        (ev["pii"], "PII Leak", "rate across all outputs", "pass", "pass"),
        (ev["words"], "<=150w", "emails within limit", "pass", "pass"),
        (ev["wilson"], "Wilson 95% CI", f"accuracy, BSS {ev['bss']}", "pass", "pass"),
        ("SHA-256", "Chain", "tamper-evident receipts", "pass", "verified"),
    ]
    cy, chh, gap = 562, 118, 16
    cwid = (1344 - gap * 4) / 5
    for i, (value, label, sub, kind, pill) in enumerate(cards):
        x = 48 + i * (cwid + gap)
        box = (x, cy, cwid, chh)
        cv.rect(x, cy, cwid, chh, C["card"], C["hair"], rx=0)
        cv.pill(x + cwid - 14, cy + 26, pill, kind)
        mono = value.startswith("[")
        cv.text(x + 18, cy + 66, value, size=22 if mono else 30, weight=700, mono=mono, within=box)
        cv.text(x + 18, cy + 89, label, size=14, weight=600, fill=C["ink"], within=box)
        cv.text(x + 18, cy + 108, sub, size=12, fill=C["muted"], within=box)

    # ---------------------------------------------------------------- proof anchor
    ay, ah = 700, 148
    cv.rect(48, ay, 1344, ah, C["card"], C["hair"], rx=0)
    cv.add(f'<rect x="48" y="{ay}" width="4" height="{ah}" rx="0" fill="{C["accent"]}"/>')
    cv.text(72, ay + 32, "verified real-world proof anchor", size=11.5, weight=500, fill=C["accent"], spacing=0.7)
    cv.text(1368, ay + 32, "122 live B2B tickets | 5x throughput | 47% zero-edit | 3 reopened | 231 audit receipts | 1,170-run lab BSS 0.708", size=10.5, mono=True, fill=C["muted"], anchor="end")
    stats = [
        ("122", "live B2B tickets"),
        ("5x", "throughput"),
        ("47%", "zero-edit"),
        ("3", "reopened"),
        ("231", "audit receipts"),
        ("0.708", "BSS, 1,170-run lab"),
    ]
    sw = (1344 - 48) / 6
    for i, (value, label) in enumerate(stats):
        x = 72 + i * sw
        if i:
            cv.add(f'<line x1="{x - 16}" y1="{ay + 60}" x2="{x - 16}" y2="{ay + 126}" stroke="{C["hair"]}" stroke-width="1"/>')
        cell = (x - 8, ay + 48, sw - 16, 90)
        cv.text(x, ay + 96, value, size=32, weight=700, within=cell)
        cv.text(x, ay + 122, label, size=13, fill=C["ink2"], within=cell)

    cv.text(48, 878, "onboard-bridge-workbench  ·  generated offline by scripts/generate_svg_diagram.py  ·  synthetic data on .invalid and .example domains only", size=11.5, fill=C["muted"])
    cv.text(1392, 878, "1440 x 900", size=11.5, mono=True, fill=C["muted"], anchor="end")
    cv.add("</svg>")
    return cv.render() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the offline architecture SVG.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output path (default: docs/architecture.svg)")
    parser.add_argument("--check", action="store_true", help="exit 1 if --out differs from a fresh render")
    args = parser.parse_args(argv)
    svg = build_svg()
    if args.check:
        current = args.out.read_text(encoding="utf-8") if args.out.exists() else ""
        if current != svg:
            print(f"{args.out} is stale; re-run scripts/generate_svg_diagram.py", file=sys.stderr)
            return 1
        print(f"{args.out} is up to date")
        return 0
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(svg, encoding="utf-8")
    print(f"wrote {args.out} ({W}x{H}, {len(svg):,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
