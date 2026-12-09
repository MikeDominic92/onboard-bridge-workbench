# DESIGN.md: OnboardBridge Visual, Interaction, and Accessibility Contract

## 1. Design Read and Identity

OnboardBridge is an **enterprise integration console**: the register of a payments workbench or an identity admin console, not a demo landing page. An onboarding engineer lives in it all day, so every reading surface is a table, a ledger, a payload well, or a form. Reading surfaces never float, nothing glows, nothing is puffy. Only the chrome layer (header, popovers, dialogs, toast, active filter pill) is frosted glass.

* **Canvas:** stark porcelain white in Day mode, slate navy obsidian in Night mode.
* **Accent:** one disciplined royal indigo (OKLCH hue `268`) for the primary action, the active tab rule, links, and the focus ring. Never as a gradient, glow, or tinted icon tile.
* **Geometry:** crisp structural corners (`3px / 5px / 6px`), 1px hairlines, border-divided strips instead of floating KPI cards. Nested radii are concentric (`outer = inner + padding`).
* **Ambient wash:** one royal indigo (hue `268`) radial sheen at 5% (Day) / 6% (Night) at the very top edge of the canvas, behind the frosted header. Never purple or cyan neon.

**Anti-slop bans (`REFLEX = 0`):** no warm cream canvas, no Inter, no 3-equal-card metric grids, no tracked uppercase eyebrows, no pill bubbles inside padded grey boxes, no backdrop blur behind reading copy (tables, payload wells, forms, logs, panels), no glass inside glass, no cards inside cards, no muddy black drop shadows in Day mode, no `transition: all`, no `scale()` press on buttons, no raw hex in `frontend/src/**`, no em/en dashes or spaced hyphens in visible copy, no seed / preview / endpoint strings on the main canvas (they live in the `Lab Controls` popover).

## 2. Stack Lock

* React `19.3.1` + Vite `8` + TypeScript strict + Tailwind CSS `4.3.5` mapped onto semantic tokens only.
* Single headless primitive base: `@base-ui/react` (Tabs, Popover, Dialog). Icons: `lucide-react`.
* Self-hosted fonts, zero CDN: `@fontsource-variable/plus-jakarta-sans` (UI) and `@fontsource/ibm-plex-mono` (payloads, hashes, codes, timestamps).
* `tabular-nums` on every metric, timestamp, count, offset, and hash.

## 3. Palette (source of truth: `tokens.json`, mirrored in `frontend/src/styles/tokens.css`)

| Role | Day | Night |
| :--- | :--- | :--- |
| Canvas | `oklch(0.992 0.001 260)` | `oklch(0.135 0.014 265)` |
| Panel (card) | `oklch(0.999 0.0005 260)` | canvas `+3%`: `color-mix(in oklch, canvas, oklch(1 0 265) 3%)` |
| Popover | `oklch(0.999 0.0005 260)` | canvas `+6%`: `color-mix(..., 6%)` |
| Header / table band | `oklch(0.974 0.003 260)` | canvas `+8%`: `color-mix(..., 8%)` |
| Chrome solid (glass fallback) | `oklch(0.992 0.001 260)` | `oklch(0.155 0.015 265)` |
| Code / payload inset | `oklch(0.966 0.004 262)` | `oklch(0.112 0.013 265)` |
| Hairline border | `oklch(0.875 0.008 260)` | `oklch(0.285 0.016 265)` |
| Ink | `oklch(0.175 0.015 265)` | `oklch(0.955 0.006 265)` |
| Accent | `oklch(0.435 0.155 268)` | `oklch(0.5 0.16 268)` |

All text pairs clear WCAG 2.2 AA (`>= 4.5:1`); control boundaries clear `>= 3:1`.

## 3a. Materials and Elevation (Round 3)

**Golden rule: glass is chrome, reading stays matte.**

| Material | Where | Recipe |
| :--- | :--- | :--- |
| Optical glass (`.glass`) | Sticky header | tint `--glass-tint` (Day `0.84` alpha, Night `0.78`), `backdrop-filter: blur(16px) saturate(175%)` (plus `-webkit-`), `inset 0 1px 0 var(--glass-rim-hi)`, `inset 0 -1px 0 var(--glass-rim-lo)`, sheen `linear-gradient(180deg, oklch(1 0 0 / 0.24) 0%, transparent 55%)` (Night `0.06`) on `::after`, indigo-tinted soft shadow. |
| Floating glass (`.glass-float`) | `Lab Controls` popover, Guided Tour and Eval Suite dialogs, toast | Same stack with the denser `--glass-tint-float` (Day `0.86`, Night `0.80`) and the float shadow. |
| Diagonal Fresnel rim (`.glass-rim`) | Header, popover, toast | 1px `::before` ring: a 115deg gradient masked to the border box (`mask-composite: exclude`), so only the edge catches light. |
| Frosted pill | Active segmented filter | `--glass-pill` tint + blur, indigo ring, specular top edge. |
| Matte raised (`.panel`, `.surface-matte`, `.glance`, `.ledger-strip`) | Every reading surface | Opaque card fill + `--elevation-raised`: `0 0 0 1px ring`, `0 1px 2px -1px tint-sm`, `0 4px 14px -4px tint-md`, `inset 0 1px 0 specular`. Night drops the drop shadows and keeps an 8% white ring + 8% white top rim. |
| Matte well (`.matte-well`, `.inset`) | Tables and KPI tiles inside a frosted dialog, payload wells | Opaque; dense copy never sits on blur. |

* Text over glass is tinted to `>= 4.5:1` against any scrolled content; sheen and rim sit on pseudo elements under the content (`isolation: isolate`, `z-index: -1`).
* **Fallback:** under `prefers-reduced-transparency: reduce` or `prefers-contrast: more`, every glass surface becomes opaque `--surface-chrome-solid` with `backdrop-filter: none`.
* **Tactile press:** primary buttons carry `inset 0 1px 0 oklch(1 0 0 / 0.24)` and a 6% brighter top (`color-mix` in OKLCH). `:active` sinks `translateY(1px)` in `90ms cubic-bezier(0.23, 1, 0.32, 1)` with the same shadow list length. Never `scale()`.
* **Hover** rules live only inside `@media (hover: hover) and (pointer: fine)`.
* **Concentric radii:** segmented track `6px` outer = `1px` border + `2px` padding + `3px` inner pill. Borderless panels put their banded title row on the exact outer radius.
* **Optical icon alignment:** leading-icon buttons (`.btn-lead`) take `2px` less padding on the icon side.
* **Spacing:** `20px` between major groups, `6px to 12px` inside related controls.
* **Motion:** `140ms to 200ms cubic-bezier(0.23, 1, 0.32, 1)` on `transform, opacity, box-shadow, background-color, border-color` only; no tab-switch fades; full `prefers-reduced-motion` support.

## 4. Layout Contract

1. **Single-row frosted header (56px on desktop, sticky from 1200px):** brand mark and tenant profile selector on the left, five slim tab links in the center (`Health Queue`, `SAML & SCIM`, `Webhook Replay`, `Comms & Ledger`, `Architecture`), one quiet `Lab Controls` popover (guided tour, eval suite, reset workspace, sandbox and seed status) plus the theme toggle on the right. Below 1024px the tabs drop to a second row inside the same header; they never scroll or clip.
2. **Tenant health ledger strip:** one horizontal, border-divided row (tenant, IdP / HRIS stack, health score, SAML health, SCIM sync, webhook delivery, open blockers, SHA-256 receipts). Modeled impact notes live in a single footnote line, not in cards.
3. **Table-first alert queue:** Severity, Channel, Code, Issue and Impact, Detected UTC, Action. Filters are a recessed segmented track with a frosted active pill (2 x 2 grid below 400px, labels wrap and never clip). Rows take a crisp indigo hover tint. Below 900px rows restack into labeled blocks.
4. **Workbench panels:** matte raised panels with a banded title row; payloads sit in inset wells; ledgers nested inside a panel stay flat hairline grids (no cards inside cards).

## 5. Operator Workflow Contract

* **Paste your own:** the Inspector accepts raw SAML XML (or base64 `SAMLResponse`) and SCIM JSON (error responses, User resources, PatchOp bodies, roster snapshots) and diagnoses them in the browser. Nothing is uploaded.
* **Signature lab:** Webhook Replay recomputes WebCrypto HMAC-SHA256 live from an editable secret, timestamp header, signing scheme, and body, and reports the first mismatch offset.
* **Field outputs:** `Copy Python Repro`, `Copy cURL Command`, `Copy Customer Update`, `Download Audit Receipt JSON`, each with instant inline feedback.
* **Keyboard:** `Cmd/Ctrl+Enter` runs the active diagnostic; `Escape` closes popovers and dialogs.

## 6. Viewport and A11y Floor (`FLOOR = 0`)

WCAG 2.2 AA contrast in both themes; `>= 44x44px` targets below 1024px (34px dense controls only on desktop pointers); zero horizontal overflow at `320x728`, `390x844`, `768x1024`, `1440x900`; visible `:focus-visible` rings; full `prefers-reduced-motion` support; zero console errors.
