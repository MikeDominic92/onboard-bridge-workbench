# OnboardBridge

A browser instrument that names why an enterprise SSO, SCIM, or webhook rollout is failing, from the raw payload, in one click: <!-- claim:eval_pass -->50/50<!-- /claim --> golden cases pass with a 0.00% PII leak rate.

[![ci](https://img.shields.io/github/actions/workflow/status/MikeDominic92/onboard-bridge-workbench/ci.yml?branch=main&style=flat-square&label=ci)](.github/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-2a2a28?style=flat-square)](LICENSE)
[![golden evals](https://img.shields.io/badge/golden%20evals-50%2F50-2a2a28?style=flat-square)](claims.json)

[30-Second Browser Test](#30-second-browser-test) · [3-Minute Local Verification](#3-minute-local-verification) · [Architecture](docs/ARCHITECTURE.md) · [Engineering Decisions](docs/DECISIONS.md) · [Live Browser Demo](https://onboardbridge-flagship-26.netlify.app/)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/arch-dark.png">
  <img alt="OnboardBridge faceplate: lamp row, event queue, and the eight-stage pipeline with its eval gate" src="./docs/arch-light.png" width="760">
</picture>

> [!NOTE]
> Runs 100% in your browser on synthetic RFC 2606 data (seed 20261207, zero login, zero API keys). The SAML well does structural and security-smell inspection; full XML-DSig C14N verification belongs on a server. The full FastAPI + SQLite/PostgreSQL 16 backend and its test suite live in this repo.

What is on the faceplate:

* **SAML 2.0 inspector.** Raw XML, Base64 POST, form body, or raw DEFLATE redirect (fflate). Issuer, Destination, Recipient, Audience, NameID format, Conditions with 300s skew, SessionNotOnOrAfter. Blocks SAMLStorm comment injection (CVE-2025-29775) and XML Signature Wrapping (CVE-2025-25292).
* **X.509 parser.** Zero-dependency ASN.1 DER: UTCTime and GeneralizedTime, subject, issuer, serial, WebCrypto SHA-256 fingerprint, expiry timeline.
* **Webhook verifier.** OnboardBridge canonical, Stripe (`t.rawBody` with a 300s window), GitHub, and Help Scout (HMAC-SHA1) through `crypto.subtle.verify`, plus Beacon secure mode, a non-extractable key vault, and a 20-line stdlib Python repro.
* **SCIM and HRIS.** All 10 RFC 7644 `scimType` values, roster reconciliation, and a live CSV dry run with per-row verdicts before any commit.
* **Comms and proof.** A plain-English customer email under 150 words, a named human approver, and a SHA-256 receipt chain persisted in IndexedDB.

## 30-Second Browser Test

1. **5s.** Open the live demo. It is seeded on first paint; there is no login.
2. **10s.** Press the orange key, `diagnose expired okta cert`. The queue row lights, the SAML well loads the assertion, the `IDP` lamp turns to fault, and the verdict reads `CERT_EXPIRED` with an expiry bar and a SHA-256 certificate fingerprint.
3. **15s.** Edit a live input. Change the `NotOnOrAfter` year in the XML, or open `webhook`, press `Load GitHub Golden Vector`, and add one character to the body: `verified true` flips to `verified false` and the byte counter moves. Press F5: the edit, any resolved row, and any signed receipt survive. Open `lab`, press `reset demo`, and the bench returns to seed 20261207.

Press `~` at any time to see the execution trace with a SHA-256 digest of every input.

## 3-Minute Local Verification

```bash
git clone https://github.com/MikeDominic92/onboard-bridge-workbench.git && cd onboard-bridge-workbench
make venv          # python3 -m venv .venv and backend/requirements.txt
make verify        # confidentiality, seed x2, pytest, 50 evals, claims parity, SVG, typecheck, build, anti-slop
make verify-e2e    # Playwright: axe WCAG 2.2 AA at 360, 390, 1440 in both themes, fuzz, persistence
```

Expected output, in order:

```text
{"ok": true, ...}                                         check_confidentiality.py --git-log
112 passed                                                pytest -q backend/tests
OnboardBridge eval gate | seed=20261207 | 50/50 cases passed
{"claims_in_sync": true}
verify: all gates green
15 passed                                                 playwright test
```

<!-- metrics:start -->
| Metric | Value | Gate |
|:--|--:|:--|
| Golden eval cases passed | 50/50 | all 50 |
| Fault classification accuracy | 100% | >= 94% |
| Fault accuracy Wilson 95% CI | 0.929 to 1.000 | reported |
| Customer emails under 150 words | 100% | 100% |
| Jargon-free score | 100% | >= 95% |
| PII leak rate | 0.00% | 0.00% |
| Brier skill score | 0.996 | reported |
<sub>Source: `claims.json` from `evals/results/latest.json` · seed 20261207 · golden set sha256 `dac79c667580`</sub>
<!-- metrics:end -->

The Wilson interval is the honest headline: 50 of 50 supports at least 92.9% accuracy at 95% confidence, not 100%. `claims.json` is the single source for every number above; pytest and Playwright fail if the README, the UI `data-claim` attributes, or a fresh eval run disagree with it.

The full stack runs with `docker compose up --build --wait` (PostgreSQL 16 with pgvector, FastAPI on :8000, the web build on :8080), and `make verify-pg` smoke checks it.

## Engineering Decisions & Tradeoffs

* **Rejected: an XML-DSig library in the browser.** Exclusive C14N would roughly triple the bundle, and the most used JavaScript signature library shipped the very comment bug this tool detects. The browser states its boundary instead: structural and security-smell inspection here, cryptographic verification on the server.
* **Rejected: comparing MAC hex strings.** Every verdict comes from `crypto.subtle.verify`. That is also what makes the vault honest: a key saved with `extractable: false` can verify but can never be read back.
* **Rejected: one `localStorage` blob.** Small validated preferences stay in `onboardbridge:v1:state`; receipts and drafts go to IndexedDB in `durability: "strict"` transactions, so the hash chain survives a reload mid-write.
* **Solved: SAMLStorm hides inside `textContent`.** `admin@acme-pilot.invalid<!---->.attacker.invalid` concatenates cleanly, so the detector walks comment nodes rather than reading text.
* **Solved: one trailing newline breaks a signature.** Raw provider modes sign the exact textarea bytes and show the UTF-8 length and body SHA-256 live.
* **Solved: Reset blocked by another tab.** The vault closes its handle on `blocking`, Reset closes before `deleteDatabase()`, and a `BroadcastChannel` reloads other tabs onto the seed.

More detail, including the UTCTime century rule and the zero-egress build switch, is in [docs/DECISIONS.md](docs/DECISIONS.md).

## Backend

| Component | Path | Role |
| :-- | :-- | :-- |
| PII gate | `backend/app/guardrails/policy.py` | Scrubs non-RFC 2606 emails, SSNs, phones, Luhn-valid cards, keys, and tokens; enforces draft policy |
| SAML inspector | `backend/app/services/saml_inspector.py` | Rejects DTDs (XXE safe); expired cert, Entity ID, ACS drift, NameID, clock skew, signature binding |
| SCIM reconciler | `backend/app/services/scim_reconciler.py` | HRIS against `/Users` and `/Groups`: 409 externalId, orphans, manager, department, group drift |
| Webhook replay | `backend/app/services/webhook_replay.py` | Canonical `sha256=` HMAC with `hmac.compare_digest`; 400/401/403/429/502/504 classification |
| Comms drafter | `backend/app/services/comms_drafter.py` | Email under 150 words plus escalation ticket; HTTP 422 without verified evidence |
| Audit ledger | `backend/app/db.py` | SHA-256 receipts chained from a `"0" * 64` genesis; `/api/receipts/verify` recomputes every link |

REST: `GET /api/health`, `/api/profiles`, `/api/events?profile=`, `/api/evals/latest`, `/api/receipts/verify`; `POST /api/demo/reset`, `/api/saml/inspect`, `/api/scim/reconcile`, `/api/webhooks/replay`, `/api/comms/draft`, `/api/comms/approve`.

Presets (`?profile=`): `ethena-compliance-saas` (default), `helpscout-solutions-mcp`, `doppler-secrets-onboarding`, `lms-hris-onboarding`. See [docs/TARGETS.md](docs/TARGETS.md).

Security posture and disclosure: [SECURITY.md](SECURITY.md). Data sources and seed: [DATA_PROVENANCE.md](DATA_PROVENANCE.md). Design system: [DESIGN.md](DESIGN.md).

## License

MIT. See [LICENSE](LICENSE).
