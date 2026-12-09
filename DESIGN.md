# DESIGN.md: OnboardBridge Visual, Interaction, and Accessibility Contract

## 1. Visual Direction and Anti-Slop Stance

OnboardBridge uses an **Editorial Technical Instrument** aesthetic with a distinct **Slate-Indigo precision onboarding instrument** (OKLCH hue `262`). All technical diagnostics, payloads, metrics, and audit hashes sit on calm matte surfaces with crisp 1px hairlines and `tabular-nums` alignment.

**Explicit Anti-Slop Bans (`REFLEX = 0`):** Zero purple/cyan neon glow cards, zero blurred glass behind dense reading text or tables, zero glass-on-glass stacking, zero unmapped raw hex colors outside `tokens.json` and `tokens.css`.

## 2. Verified Late-2026 Stack Lock

* React `19.3.1` + Vite `8.3.8` + TypeScript strict mode + Tailwind CSS `4.3.5`.
* Single headless primitive base: `@base-ui/react` (never mix Radix or React Aria).
* Icons: `lucide-react`. Fonts: `Inter` (UI) + `JetBrains Mono` (code, traces, SHA-256 hashes).
* Enforce `tabular-nums` on every KPI, metric, CI bound, latency, and hash; `text-wrap: balance` on headings; `text-wrap: pretty` on prose.

## 3. Three-Layer Material System (Day Light and Night Dark)

1. **Layer 1 Calm Matte Surfaces:** Zero backdrop blur behind reading copy, editors, traces, and tables.
2. **Layer 2 Optical Frosted Chrome:** Strictly scoped to the sticky top bar (Profile Switcher, Day/Night toggle, Reset Demo Data, 90s Guided Tour, Eval Drawer) with `prefers-reduced-transparency` opaque matte fallback.
3. **Layer 3 Tactile Solid Primary Actions:** Solid `--accent-primary` (`>= 4.5:1` contrast, `>= 44x44px` mobile hit target, `140ms` `cubic-bezier(0.23, 1, 0.32, 1)` press feedback).

## 4. Primary Workspace Views

1. **Onboarding Health Queue**
2. **SAML and SCIM White-Box Inspector**
3. **Webhook Replay and 20-Line Python Repro Builder**
4. **Under-150-Word Customer Email and Escalation Approval Desk**
5. **Interactive Architecture and Proof Graph (live clickable SVG + exportable HR card)**

## 5. Non-Negotiable Viewport and A11y Floor (`FLOOR = 0`)

WCAG 2.2 AA `>= 4.5:1` text and `>= 3:1` UI contrast in Light and Dark modes; `>= 44x44px` mobile tap targets; zero horizontal overflow across `320x728`, `390x844`, `768x1024`, and `1440x900`; visible `:focus-visible` rings; full `prefers-reduced-motion` support; zero console errors.
