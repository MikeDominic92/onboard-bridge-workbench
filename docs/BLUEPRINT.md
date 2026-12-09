# BLUEPRINT.md: OnboardBridge Technical Specification

## 1. Database Schema (SQLite + PostgreSQL 16 Compatible)

Tables created deterministically by `backend/app/db.py` and seeded by `scripts/seed_synthetic.py` (`seed=20261207`):
`customer_tenants`, `integration_events`, `saml_diagnostics`, `scim_sync_runs`, `webhook_deliveries`, `draft_approvals`, `audit_receipts`.

## 2. Core Backend Services

* `services/saml_inspector.py`: Deterministic SAML 2.0 XML assertion parser catching Entity ID mismatch, ACS URL drift, expired X.509 cert, missing NameID, and clock skew > 300s.
* `services/scim_reconciler.py`: Diffs HRIS rosters against SCIM `/Users` and `/Groups` to catch 409 duplicate external IDs, missing departments, and orphaned deprovisioned users.
* `services/webhook_replay.py`: Verifies HMAC-SHA256 signatures, classifies HTTP 400/401/403/429/502/504 responses, and exports a scrubbed 20-line Python `urllib` minimal repro script.
* `services/comms_drafter.py`: Builds two artifacts from verified evidence: a plain-English HR/Legal customer email strictly `<= 150` words and a structured Engineering escalation ticket.
* `guardrails/policy.py`: Enforces deterministic PII scrubbing on pasted XML/JSON traces and blocks any draft exceeding 150 words or citing unverified root causes.

## 3. Synthetic Seed and Statistical Evaluation Harness

* **Synthetic Seed:** 12 synthetic tenants (.invalid), 48 HRIS users, 18 SAML XML traces (6 valid, 12 faulted across 6 failure modes), 30 SCIM sync logs, and 24 webhook delivery events (seed=20261207).
* **Golden Eval Suite (`evals/golden.jsonl`, 50 cases):** 15 SAML fault classifications, 15 SCIM conflict diagnoses, 10 webhook HMAC/HTTP root causes, 10 under-150-word plain-English email checks.
* **Mandatory Thresholds:** `fault_accuracy >= 0.94`, `email_word_limit_compliance == 1.00` (<= 150 words), `jargon_free_score >= 0.95`, `pii_leak_rate == 0.00`. Computes Brier Skill Score and Wilson 95% confidence intervals.
