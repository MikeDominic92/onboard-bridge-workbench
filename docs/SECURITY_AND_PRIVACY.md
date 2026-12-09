# SECURITY_AND_PRIVACY.md: OnboardBridge Safety Contract

* **Zero-PII Synthetic Data:** Generated solely from `seed=20261207` with RFC 2606 `.invalid` and `.example` domains.
* **Mandatory Human Approval Gate:** Zero autonomous external sends or production writes. Every human decision writes a SHA-256 hash-chained receipt verifiable via `GET /api/receipts/verify`.
* **Automated Confidentiality CI Gate:** `scripts/check_confidentiality.py` blocks non-RFC2606 emails, secret patterns, banned employer/vendor names, hidden personal URLs, and AI attribution footers.
