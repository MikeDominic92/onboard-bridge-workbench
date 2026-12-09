# ARCHITECTURE.md: OnboardBridge System Architecture

```mermaid
flowchart LR
    A["Profile Switcher (Ethena / Help Scout / Doppler / LMS)"] --> B["Synthetic Trace Store (.invalid Seed)"]
    B --> C["Deterministic PII Redaction Gate"]
    C --> D["SAML 2.0 XML Inspector"]
    C --> E["SCIM 409 and HRIS Diff Engine"]
    C --> F["Webhook HMAC and 20-Line Python Repro"]
    D --> G["Root-Cause Evidence Bundle"]
    E --> G
    F --> G
    G --> H["Under-150-Word Comms and Escalation Drafter"]
    H --> I["Human Approval Gate (Zero Autonomous Sends)"]
    I --> J["SHA-256 Audit Receipt Ledger"]
```

## Diagrams

* `scripts/generate_svg_diagram.py` writes the offline `docs/architecture.svg` (1440 x 900, Braun palette, square corners, no external fonts or scripts); `--check` fails CI when it is stale.
* The `arch` detent on the bench renders the same eight stages as an interactive graph with the claims.json eval gate and the proof anchor. Playwright captures it as `docs/arch-light.png` and `docs/arch-dark.png`.

## Browser engine

| Module | Responsibility |
| :-- | :-- |
| `frontend/src/lib/saml.ts`, `paste.ts` | Decode XML, Base64 POST, form body, or raw DEFLATE redirect (fflate); DOMParser structural checks; SAMLStorm and XSW detectors |
| `frontend/src/lib/asn1.ts` | Zero-dependency DER parser: UTCTime and GeneralizedTime, subject, issuer, serial, algorithm; WebCrypto SHA-256 fingerprint |
| `frontend/src/lib/webhook.ts` | Canonical, Stripe, GitHub, and Help Scout verification through `crypto.subtle.verify`; Beacon secure mode |
| `frontend/src/lib/scim.ts`, `paste.ts` | RFC 7644 scimType classifier and HRIS roster reconciliation |
| `frontend/src/lib/hrisCsv.ts` | RFC 4180 CSV dry run with per-row verdicts |
| `frontend/src/lib/storage.ts` | Versioned localStorage state, IndexedDB vault, BroadcastChannel sync, export and import |
| `frontend/src/lib/trace.ts` | Execution log with SHA-256 input digests for the trace drawer |
