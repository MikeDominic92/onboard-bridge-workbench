# PRODUCT.md: OnboardBridge

## 1. Product Purpose

OnboardBridge (`onboard-bridge-workbench`) is a standalone production control plane for Compliance, HRIS, SAML 2.0, SCIM, and Webhook Integration Workbench.
It runs with zero login and zero paid API keys, ships deterministic zero-PII synthetic data (`seed=20261207`), enforces mandatory human approval gates with SHA-256 audit receipts, and includes an interactive architecture graph backed by the same claims.json numbers the README publishes.

## 2. Declarative Scenario Profile Engine (Zero Code Forks)

The LCD strip preset select and URL query parameter (`?profile=<preset-id>`) switch presets in under 1 second:

| Preset ID | Domain Archetype | Primary Demo Workflow |
| :--- | :--- | :--- |
| `ethena-compliance-saas` | Compliance Training SaaS | Expired Okta X.509 SAML signing cert, Workday HRIS 409 SCIM duplicate external ID, failing assignment webhook. |
| `helpscout-solutions-mcp` | Customer Support SaaS and MCP | Webhook HMAC signature mismatch, OAuth scope error on MCP inbox connector, customer POC discovery trace. |
| `doppler-secrets-onboarding` | Secrets Management SaaS | Entra ID SAML ACS URL drift, SCIM group deprovisioning orphan, webhook 429 retry backoff trace. |
| `lms-hris-onboarding` | B2B Learning Platform | Missing manager ID in HRIS roster sync, SAML clock skew > 300s, delayed LMS completion webhook. |

## 3. Non-Negotiable Product Invariants

* **Zero-Key Instant Boot:** Starts cleanly with `python run.py` (SQLite) or `docker compose up` (PostgreSQL 16 + `pgvector`) in deterministic `mock` mode.
* **Zero Confidential Leakage:** Uses RFC 2606 safe domains (`.invalid`, `.example`) only. Zero real employer data, zero employer AI vendor names, and zero hidden personal URLs.
* **Statistical Evaluation Gate:** `evals/golden.jsonl` contains 50 labeled cases enforcing `fault_accuracy >= 0.94`, `email_word_limit_compliance == 1.00` (<= 150 words), `jargon_free_score >= 0.95`, `pii_leak_rate == 0.00`.
