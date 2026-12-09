# Preset Competency Reference

Each preset is a declarative JSON file in `profiles/` and a matching seed in `frontend/src/lib/fixtures.ts`. Switching presets swaps tenant, events, payloads, ROI figures, and the commit key with zero code forks.

| Preset ID | Domain archetype | Competencies the preset exercises |
| :-- | :-- | :-- |
| `ethena-compliance-saas` | Compliance Training SaaS | SAML 2.0 XML and X.509 expiry, Workday SCIM 409 rehire, plain-English HR email under 150 words, white-box proof |
| `helpscout-solutions-mcp` | Customer Support SaaS and MCP | Tailored POC tenant, webhook HMAC (SHA-256 and SHA-1), Beacon secure mode, OAuth scope triage, support deflection ROI |
| `doppler-secrets-onboarding` | Secrets Management SaaS | Entra ID ACS drift, SCIM deprovisioning hygiene, `userName` equals `emails[0].value`, async written troubleshooting |
| `lms-hris-onboarding` | B2B Learning Platform | HRIS CSV manager ID dry run, SAML clock skew, LMS completion callback replay |
