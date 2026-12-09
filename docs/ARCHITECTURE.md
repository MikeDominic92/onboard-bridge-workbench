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

## Offline SVG and HR Executive Showcase Card

* `scripts/generate_svg_diagram.py` generates crisp offline `docs/architecture.svg` (zero external CDN fonts or scripts).
* The frontend embeds an interactive **Architecture and Proof Graph** tab displaying live flow inspection, eval pass metrics, and a downloadable SVG/PNG architecture card (`docs/architecture-card.png`) ready for executive cover letters and HR direct messages.
