# Data Provenance

Every byte of demo data in this repository is generated, deterministic, and synthetic.

| Source | Generator | Determinism |
| :-- | :-- | :-- |
| Backend seed (tenants, HRIS users, SAML traces, SCIM runs, webhook deliveries, receipts) | `backend/app/seed.py` via `scripts/seed_synthetic.py` | `seed=20261207`; CI seeds twice and diffs the digests |
| Browser fixtures (SAML assertions, synthetic X.509 DER, SCIM rosters, webhook bodies) | `frontend/src/lib/fixtures.ts`, `saml.ts`, `asn1.ts` | `mulberry32(20261207 + offset)` |
| HRIS roster CSV | `frontend/src/lib/hrisCsv.ts` (`presetCsv`) | fixed name lists, planted defects at fixed rows |
| Golden eval suite | `evals/build_golden.py` into `evals/golden.jsonl` | 50 cases; PII edge cases use `{{PII_*}}` placeholders expanded only at runtime |
| Published metrics | `evals/run_eval.py` into `evals/results/latest.json`, then `scripts/sync_claims.py` into `claims.json` | parity enforced by pytest and Playwright |

## Domains

Only RFC 2606 reserved names appear: `.invalid` for tenants and mailboxes (for example `larkspur-health.invalid`), `.example` for service-provider hosts (for example `training-app.example`). No real company, person, or address is represented. Identity products (Okta, Microsoft Entra ID, Google Workspace, OneLogin) and HRIS products (Workday, BambooHR, Rippling, UKG Pro) are named only as integration targets.

## Certificates

X.509 certificates are built in the browser by a minimal ASN.1 DER encoder with random moduli and random signature bytes. They parse correctly and carry real validity windows, but no CA signed them and no private key exists.

## Known-answer vectors

| Vector | Source |
| :-- | :-- |
| GitHub `X-Hub-Signature-256` (`It's a Secret to Everybody`, `Hello, World!`) | GitHub webhook validation documentation |
| Stripe, Help Scout, Beacon, OnboardBridge canonical | Computed independently with Python `hmac` and checked in the browser with `crypto.subtle.verify` |

## Public specifications

SAML 2.0 Core and Bindings (OASIS), XML Signature (W3C), RFC 5280 (X.509), RFC 7643 and RFC 7644 (SCIM 2.0), RFC 1951 (DEFLATE), RFC 2104 (HMAC), RFC 4180 (CSV), CVE-2025-29775, CVE-2025-25292.
