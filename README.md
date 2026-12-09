# OnboardBridge

**A white-box integration workbench for Compliance, HRIS, SAML 2.0, SCIM, and webhook onboarding.**
It isolates the root cause of a broken enterprise rollout in minutes, then drafts a plain-English customer email (150 words max) and a structured engineering escalation. A named human approves every decision, and each decision is sealed in a SHA-256 hash-chained audit receipt.

Zero login. Zero paid API keys. Deterministic synthetic data (`seed=20261207`) on RFC 2606 reserved domains only.

![OnboardBridge architecture and proof card](docs/architecture.svg)

## Quickstart

```bash
# Local: SQLite, deterministic mock mode
pip install -r backend/requirements.txt
python run.py                 # http://127.0.0.1:8000  (API docs at /docs)
python run.py --reset         # re-seed the synthetic dataset first

# Full stack: PostgreSQL 16 + pgvector, API, static web UI
docker compose up --build     # UI http://127.0.0.1:8080, API http://127.0.0.1:8000
```

`run.py` sets `APP_LLM_MODE=mock`, seeds `onboardbridge_demo.db` when it is empty, prints a startup banner, and serves the built SPA from `frontend/dist` when present. Configuration defaults live in `.env.example`; nothing is required to boot.

## Scenario presets

Switch with the top-bar Profile Switcher or `?profile=<preset-id>`. Presets are declarative JSON in `profiles/`, so adding one needs no code fork.

| Preset ID | Archetype | Primary demo workflow |
| :--- | :--- | :--- |
| `ethena-compliance-saas` (default) | Compliance Training SaaS | Expired Okta X.509 SAML signing cert, Workday SCIM 409 duplicate externalId, assignment webhook 502 |
| `helpscout-solutions-mcp` | Customer Support SaaS and MCP | Webhook HMAC signature mismatch, MCP inbox connector OAuth 403, POC discovery trace |
| `doppler-secrets-onboarding` | Secrets Management SaaS | Entra ID SAML ACS URL drift, SCIM deprovisioning orphan, webhook 429 retry backoff |
| `lms-hris-onboarding` | B2B Learning Platform | Missing manager ID in HRIS roster sync, SAML clock skew over 300s, LMS completion webhook 504 |

## What is inside

| Component | Path | What it does |
| :--- | :--- | :--- |
| PII redaction gate | `backend/app/guardrails/policy.py` | Scrubs non-RFC 2606 emails, SSNs, phones, Luhn-valid cards, API keys, bearer tokens, and private keys. Also scores jargon and enforces draft policy. |
| SAML 2.0 inspector | `backend/app/services/saml_inspector.py` | Parses XML with DTDs rejected (XXE safe). Detects `EXPIRED_X509_CERT`, `ENTITY_ID_MISMATCH`, `ACS_URL_DRIFT`, `MISSING_NAME_ID`, `CLOCK_SKEW_EXCEEDED`, and `INVALID_SIGNATURE_OR_XML`. |
| SCIM reconciler | `backend/app/services/scim_reconciler.py` | Diffs the HRIS roster against SCIM `/Users` and `/Groups`: 409 duplicate externalId, orphaned deprovisioned users, missing manager or department, group drift. |
| Webhook replay | `backend/app/services/webhook_replay.py` | Canonical `sha256=` HMAC with `hmac.compare_digest`. Classifies 400/401/403/429/502/504 and exports a scrubbed **20-line** stdlib `urllib` repro that reads its secret from `WEBHOOK_SIGNING_SECRET`. |
| Comms drafter | `backend/app/services/comms_drafter.py` | Customer email (150 words max, no protocol jargon, no dashes) plus an escalation ticket. Returns **HTTP 422** without a verified root cause and evidence IDs. |
| Audit ledger | `backend/app/db.py` | `receipt_hash = sha256(canonical_json({sequence, created_at, profile_id, action_type, actor, summary, payload_digest, prev_hash}))` chained from a `"0" * 64` genesis. |
| Seed | `scripts/seed_synthetic.py` | 12 tenants, 48 HRIS users, 18 SAML traces (6 valid, 12 faulted), 30 SCIM runs, 24 webhook deliveries, 24 integration events, 4 genesis receipts. Byte-identical across resets. |

### REST API

| Method | Path | Purpose |
| :--- | :--- | :--- |
| GET | `/api/health` | Service, mode, DB backend, seed, receipt chain status |
| GET | `/api/profiles` | Default profile and the four presets |
| POST | `/api/demo/reset` | Re-seed the deterministic dataset |
| GET | `/api/events?profile=<id>` | Tenant, KPIs, timeline, SAML / SCIM / webhook samples, receipts |
| POST | `/api/saml/inspect` | `{raw_xml}` or `{trace_id}` |
| POST | `/api/scim/reconcile` | `{hris_roster, scim_users, scim_groups}` or `{run_id}` |
| POST | `/api/webhooks/replay` | `{payload, http_status, signing_secret, received_signature, ...}` or `{event_id}` |
| POST | `/api/comms/draft` | `{fault_code, verified_root_cause, evidence_ids}`; 422 if unverified |
| POST | `/api/comms/approve` | Human decision; 422 if over 150 words, PII present, or no evidence; writes a receipt |
| GET | `/api/evals/latest` | Latest eval report (runs the eval if none exists) |
| GET | `/api/receipts/verify` | Recomputes every hash link from genesis |

## Evaluation gate

`evals/golden.jsonl` holds 50 labeled cases: 15 SAML, 15 SCIM, 10 webhook, and 10 email. Pasted-PII edge cases use `{{PII_*}}` placeholders that are expanded only at runtime, so no literal PII is ever committed. `evals/run_eval.py` exits non-zero if any threshold fails.

| Slice | Cases | Accuracy | Wilson 95% CI | Brier | Baseline Brier | Brier Skill Score |
| :--- | ---: | ---: | :---: | ---: | ---: | ---: |
| SAML | 15 | 1.000 | [0.796, 1.000] | 0.0005 | 0.160 | 0.997 |
| SCIM | 15 | 1.000 | [0.796, 1.000] | 0.0009 | 0.160 | 0.994 |
| Webhook | 10 | 1.000 | [0.723, 1.000] | 0.0010 | 0.160 | 0.994 |
| Email | 10 | 1.000 | [0.723, 1.000] | 0.0001 | 0.160 | 0.999 |
| **Overall** | **50** | **1.000** | **[0.929, 1.000]** | **0.0006** | **0.160** | **0.996** |

| Threshold | Target | Actual |
| :--- | :---: | :---: |
| `fault_accuracy` | >= 0.94 | 1.00 |
| `email_word_limit_compliance` | == 1.00 | 1.00 (max 120 words) |
| `jargon_free_score` | >= 0.95 | 1.00 |
| `pii_leak_rate` | == 0.00 | 0.00 |

The baseline is a majority-label prevalence forecaster per slice, and BSS = `1 - brier / baseline_brier`. The Wilson interval is the honest headline: 50 of 50 correct supports at least 92.9% accuracy at 95% confidence, not 100%. As a check on the gate itself, disabling the scrubbers makes it fail with a 0.12 leak rate.

```bash
python evals/run_eval.py                  # writes evals/results/latest.json
python evals/run_eval.py --save-baseline  # also writes evals/results/baseline.json
python evals/build_golden.py              # regenerate golden.jsonl after case design changes
```

## Safety guarantees

- **Zero autonomous sends.** Drafts are always `pending_human_approval`, and every approval response carries `autonomous_send_executed: false`.
- **Evidence or nothing.** Drafting without a verified root cause and at least one evidence ID returns HTTP 422 (`UNVERIFIED_ROOT_CAUSE`).
- **Tamper evidence.** Editing any receipt breaks the chain at that sequence, and `/api/receipts/verify` and `/api/health` report it.
- **Zero-PII synthetic data.** Every tenant, user, and host is on a `.invalid` or `.example` domain. Demo signing secrets are `whsec_demo_*` placeholders.
- **XXE safe.** XML containing `DOCTYPE` or `ENTITY` declarations is rejected before parsing.
- **Confidentiality CI gate.** `scripts/check_confidentiality.py` fails the build on non-RFC 2606 emails, secret-shaped tokens, private keys, banned vendor or personal-site patterns, and AI attribution footers, in both files and commit messages. Private patterns can be supplied through the `CONFIDENTIALITY_EXTRA_PATTERNS` secret so they are never committed.

## Development

```bash
pytest -q backend/tests                                   # API, services, guardrails, evals, SVG, scanner
python scripts/seed_synthetic.py --reset                  # prints counts and a determinism digest
python scripts/check_confidentiality.py --git-log         # exit 0 when clean
python scripts/generate_svg_diagram.py                    # regenerates docs/architecture.svg (offline, 1440x900)
python scripts/generate_svg_diagram.py --check            # CI: fail if the committed SVG is stale
```

CI (`.github/workflows/ci.yml`) runs the confidentiality scan, a two-run seed determinism diff, pytest, the 50-case eval gate, the SVG generation check, and the frontend build.

## License

MIT. See `LICENSE`.
