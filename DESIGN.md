# DESIGN.md: OnboardBridge Visual, Interaction, and Accessibility Contract

## 1. Design Read and Identity

OnboardBridge is an **enterprise integration console**: the register of a payments workbench or an identity admin console, not a demo landing page. An onboarding engineer lives in it all day, so every surface is a table, a ledger, a payload well, or a form. Nothing floats, nothing glows, nothing is puffy.

* **Canvas:** stark porcelain white in Day mode, slate navy obsidian in Night mode.
* **Accent:** one disciplined royal indigo (OKLCH hue `268`) for the primary action, the active tab rule, links, and the focus ring. Never as a gradient, glow, or tinted icon tile.
* **Geometry:** crisp structural corners (`3px / 5px / 6px`), 1px hairlines, border-divided strips instead of floating KPI cards.

**Anti-slop bans (`REFLEX = 0`):** no warm cream canvas, no Inter, no 3-equal-card metric grids, no tracked uppercase eyebrows, no pill bubbles inside padded grey boxes, no backdrop blur, no colored shadows, no raw hex in `frontend/src/**`, no em/en dashes or spaced hyphens in visible copy.

## 2. Stack Lock

* React `19.3.1` + Vite `8` + TypeScript strict + Tailwind CSS `4.3.5` mapped onto semantic tokens only.
* Single headless primitive base: `@base-ui/react` (Tabs, Popover, Dialog). Icons: `lucide-react`.
* Self-hosted fonts, zero CDN: `@fontsource-variable/plus-jakarta-sans` (UI) and `@fontsource/ibm-plex-mono` (payloads, hashes, codes, timestamps).
* `tabular-nums` on every metric, timestamp, count, offset, and hash.

## 3. Palette (source of truth: `tokens.json`, mirrored in `frontend/src/styles/tokens.css`)

| Role | Day | Night |
| :--- | :--- | :--- |
| Canvas | `oklch(0.992 0.001 260)` | `oklch(0.135 0.014 265)` |
| Panel | `oklch(0.999 0.0005 260)` | `oklch(0.178 0.015 265)` |
| Header / table band | `oklch(0.974 0.003 260)` | `oklch(0.205 0.016 265)` |
| Code / payload inset | `oklch(0.966 0.004 262)` | `oklch(0.112 0.013 265)` |
| Hairline border | `oklch(0.875 0.008 260)` | `oklch(0.285 0.016 265)` |
| Ink | `oklch(0.175 0.015 265)` | `oklch(0.955 0.006 265)` |
| Accent | `oklch(0.435 0.155 268)` | `oklch(0.5 0.16 268)` |

All text pairs clear WCAG 2.2 AA (`>= 4.5:1`); control boundaries clear `>= 3:1`.

## 4. Layout Contract

1. **Single-row header (max 56px on desktop):** brand mark and tenant profile selector on the left, five slim tab links in the center (`Health Queue`, `SAML & SCIM`, `Webhook Replay`, `Comms & Ledger`, `Architecture`), one quiet `Lab Controls` popover (guided tour, eval suite, reset workspace, sandbox and seed status) plus the theme toggle on the right. Below 1024px the tabs drop to a second row inside the same header; they never scroll or clip.
2. **Tenant health ledger strip:** one horizontal, border-divided row (tenant, IdP / HRIS stack, health score, SAML health, SCIM sync, webhook delivery, open blockers, SHA-256 receipts). Modeled impact notes live in a single footnote line, not in cards.
3. **Table-first alert queue:** Severity, Channel, Code, Issue and Impact, Detected UTC, Action. Filters are rectangular segmented buttons. Below 900px rows restack into labeled blocks.
4. **Workbench panels:** flat panels with a banded title row; payloads sit in inset wells.

## 5. Operator Workflow Contract

* **Paste your own:** the Inspector accepts raw SAML XML (or base64 `SAMLResponse`) and SCIM JSON (error responses, User resources, PatchOp bodies, roster snapshots) and diagnoses them in the browser. Nothing is uploaded.
* **Signature lab:** Webhook Replay recomputes WebCrypto HMAC-SHA256 live from an editable secret, timestamp header, signing scheme, and body, and reports the first mismatch offset.
* **Field outputs:** `Copy Python Repro`, `Copy cURL Command`, `Copy Customer Update`, `Download Audit Receipt JSON`, each with instant inline feedback.
* **Keyboard:** `Cmd/Ctrl+Enter` runs the active diagnostic; `Escape` closes popovers and dialogs.

## 6. Viewport and A11y Floor (`FLOOR = 0`)

WCAG 2.2 AA contrast in both themes; `>= 44x44px` targets below 1024px (34px dense controls only on desktop pointers); zero horizontal overflow at `320x728`, `390x844`, `768x1024`, `1440x900`; visible `:focus-visible` rings; full `prefers-reduced-motion` support; zero console errors.
