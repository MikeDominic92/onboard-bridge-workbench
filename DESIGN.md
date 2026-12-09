# DESIGN.md: OnboardBridge Faceplate

OnboardBridge is drawn as a hardware instrument: a matte aluminum faceplate with one orange commit key, a row of recessed lamps, and a bench of square detents. Reference points are the Braun ET66 calculator, the Teenage Engineering TX-6 mixer, and a developer workbench drawer. Tokens live in `tokens.json` (W3C DTCG) and `frontend/src/styles/tokens.css`.

## Palette

Every text pair is WCAG 2.2 AA (>= 4.5:1). Ratios are against `--bg`.

| Token | Light · Braun matte aluminum | Dark · anodized anthracite | Role |
| :-- | :-- | :-- | :-- |
| `--bg` | `#ECEAE2` | `#141413` | chassis |
| `--well` | `#DFDDD3` | `#1D1D1B` | recessed LCD and instrument well |
| `--surface` | `#F7F6F1` | `#232320` | matte reading surface |
| `--ink` | `#141412` (15.31:1) | `#EAE8E1` (15.04:1) | text |
| `--muted` | `#52514B` (6.61:1) | `#A8A69E` (7.56:1) | secondary text, labels |
| `--border` | `#1A1A18` | `#3B3B36` | 1px instrument bezel |
| `--rule` | `#C6C3B8` | `#2E2E2A` | 1px row hairline |
| `--accent` | `#B83B14`, ink `#FFFFFF` | `#FF7847`, ink `#141413` | the single commit key and the focus ring |
| `--accent-hover` | `#9C300E` | `#FF9066` | commit key hover |

Status text chips: pass `#005A2E` on `#DCECE2`, warn `#6E4600` on `#F4E9C4`, fault `#9E1810` on `#F5DDD9` (dark: `#6EE7A8` on `#123322`, `#FCD34D` on `#362A0B`, `#FCA5A5` on `#3B1616`).

LED pigments exist only inside the 8px lamps: live `#006837`, fault `#B81D13`, wait `#D4A106`, sync `#E85D1A`, off `#2A2A28`. The dark theme lifts the lit pigments one step so a lamp stays legible on anthracite; the off state never changes. A lamp always sits next to its state in text, so color is never the only cue.

## Type

| Role | Face | Setting |
| :-- | :-- | :-- |
| Bezel labels | Space Grotesk Variable 5.3.1 | 11px, weight 500, tracking +0.06em, lowercase. Never inside numeric tables. |
| Prose, verdicts, customer comms | Hanken Grotesk Variable 5.3.1 | 13.5px to 14px, line-height 1.48 |
| XML, ASN.1, JSON, hex, readouts | JetBrains Mono Variable 5.3.1 | 12px / 20px, `"liga" 0, "calt" 0`, `tabular-nums` |

All three are self-hosted through `@fontsource-variable`. No CDN, no other family.

## Geometry and motion law

* `border-radius: 0` on every panel, key, field, table, chip, detent, popover, and dialog. The 8px LED lamps are the only round shapes (`9999px`).
* No drop shadows. The one shadow in the system is the lamp socket: `inset 0 1px 1px rgba(0,0,0,0.55)`.
* No gradients and no backdrop blur. The only background image is the two-triangle CSS caret on the preset select.
* Press: a 1px `translateY(1px)` drop plus a 1px bezel snap to `--ink`. Nothing scales.
* Mode switches are instant (0ms). Hover transitions are `150ms cubic-bezier(0.23, 1, 0.32, 1)` inside `@media (hover: hover) and (pointer: fine)`. `prefers-reduced-motion: reduce` stops the lamp blink and replaces it with a static ring.
* A lamp blinks (`steps(2, end)`) only while an asynchronous check is running. An idle lamp is dark `#2A2A28`, never a fake glow.

## Topology

1. **LCD strip** (`data-testid="topbar"`, 36px): lowercase `onboardbridge` stencil, preset select (`?profile=`), a recessed readout with tenant, IdP and HRIS, and one plain-English sentence, the single orange commit key, then `lab`, `~ trace`, and `day / night`.
2. **Lamp row** (`data-testid="led-row"`, 24px): `IDP · ACS · CLK · DIR · HOOK · TEST`, each driven by a real engine result.
3. **Bench** (12-column module, 4:8 split at 1024px and up): left is telemetry, channel detents (`all | saml | scim | hook`), and a 28px-row event queue; a keyboard-resizable separator holds the split between 25% and 55%; right is the six-detent instrument toggle (`saml | scim | webhook | hris diff | comms & roi | arch`) above the live trace well. Below 1024px the bench stacks.
4. **Trace drawer**: `~` toggles a monospace execution log with timestamps and SHA-256 input digests.
5. **Honest footer**: plain DOM text stating the browser boundary, the seed, and persistence.

## Mobile

At 768px and below, every interactive control is at least 44 x 44px, editable fields use 16px text so iOS Safari never zooms, the chassis uses `min-height: 100svh`, and nothing overflows horizontally at 360, 390, or 1440 wide. Playwright enforces all of this along with axe (`wcag2a`, `wcag2aa`, `wcag21aa`, `wcag22aa`).

## Copy

Lowercase silkscreen for bezel labels, sentence case for prose, literal verbs on keys (`inspect`, `verify`, `classify`, `attach`, `approve`). No uppercase tracked eyebrows, no emoji, no punctuation dashes. `scripts/anti_slop_check.py` enforces the denylist on the repo and on `frontend/dist/`.
