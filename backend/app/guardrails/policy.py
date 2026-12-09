"""Deterministic guardrails: PII scrubbing, jargon scoring, and draft policy.

Everything here is pure Python and regex based so results are reproducible and
auditable (no model calls). RFC 2606 synthetic addresses (``.invalid``,
``.example`` and the ``example.com/net/org`` family) and ``whsec_demo_*``
placeholders are treated as safe; everything else that looks like a person or a
credential is redacted.
"""

from __future__ import annotations

import re
from typing import Any

WORD_LIMIT = 150

SAFE_EMAIL_SUFFIXES = (".invalid", ".example", "example.com", "example.net", "example.org")

# --------------------------------------------------------------------------- PII patterns

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL
)
_BEARER_RE = re.compile(r"\bBearer\s+(?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]{12,}")
_SECRET_TOKEN_RES = (
    re.compile(r"\bsk-(?:[A-Za-z0-9]+-)*[A-Za-z0-9_]{16,}"),
    re.compile(r"\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    # Real webhook signing secrets; the ``whsec_demo_`` placeholder family is allowed.
    re.compile(r"\bwhsec_(?!demo_)[A-Za-z0-9_]{8,}"),
)
_CARD_RE = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
_SSN_RE = re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])")
_PHONE_RE = re.compile(
    r"(?<![\w-])(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?![\w-])"
)
_EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b")


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def is_safe_email_domain(domain: str) -> bool:
    d = domain.lower().rstrip(".")
    for suffix in SAFE_EMAIL_SUFFIXES:
        if suffix.startswith("."):
            if d.endswith(suffix):
                return True
        elif d == suffix or d.endswith("." + suffix):
            return True
    return False


def scrub_pii(text: str) -> tuple[str, dict[str, Any]]:
    """Redact PII and secrets.

    Returns ``(scrubbed_text, {"pii_detected": int, "redacted_fields": [...]})``.
    ``redacted_fields`` lists the categories found, in first-seen order.
    """
    if not text:
        return text or "", {"pii_detected": 0, "redacted_fields": []}

    found: list[str] = []
    count = 0

    def mark(field: str) -> None:
        nonlocal count
        count += 1
        if field not in found:
            found.append(field)

    def sub(pattern: re.Pattern[str], field: str, replacement: str, s: str) -> str:
        def _repl(m: re.Match[str]) -> str:
            mark(field)
            return replacement

        return pattern.sub(_repl, s)

    out = sub(_PRIVATE_KEY_RE, "private_key", "[REDACTED_PRIVATE_KEY]", text)
    out = sub(_BEARER_RE, "secret_token", "Bearer [REDACTED_TOKEN]", out)
    for pat in _SECRET_TOKEN_RES:
        out = sub(pat, "secret_token", "[REDACTED_TOKEN]", out)

    def card_repl(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            mark("credit_card")
            return "[REDACTED_CARD]"
        return m.group(0)

    out = _CARD_RE.sub(card_repl, out)
    out = sub(_SSN_RE, "ssn", "[REDACTED_SSN]", out)
    out = sub(_PHONE_RE, "phone", "[REDACTED_PHONE]", out)

    def email_repl(m: re.Match[str]) -> str:
        if is_safe_email_domain(m.group(1)):
            return m.group(0)
        mark("email")
        return "[REDACTED_EMAIL]"

    out = _EMAIL_RE.sub(email_repl, out)
    return out, {"pii_detected": count, "redacted_fields": found}


def scrub_value(value: Any) -> Any:
    """Recursively scrub strings inside JSON-like structures."""
    if isinstance(value, str):
        return scrub_pii(value)[0]
    if isinstance(value, list):
        return [scrub_value(v) for v in value]
    if isinstance(value, dict):
        return {k: scrub_value(v) for k, v in value.items()}
    return value


# --------------------------------------------------------------------------- words & jargon


_WORD_RE = re.compile(r"\S+")


def count_words(text: str) -> int:
    """Whitespace tokens that contain at least one letter or digit."""
    return sum(1 for tok in _WORD_RE.findall(text or "") if any(c.isalnum() for c in tok))


JARGON_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(rx, re.IGNORECASE))
    for label, rx in (
        ("AssertionConsumerServiceURL", r"AssertionConsumerService(?:URL)?"),
        ("AuthnContextClassRef", r"AuthnContext\w*"),
        ("NotOnOrAfter", r"\bNotOnOrAfter\b"),
        ("NotBefore", r"\bNotBefore\b"),
        ("HMAC", r"\bHMAC(?:-?SHA-?256)?\b"),
        ("SHA-256", r"\bSHA-?256\b"),
        ("409 Conflict", r"\b409\s+Conflict\b"),
        ("HTTP status code", r"\bHTTP\s*/?\s*\d(?:\.\d)?\s*\d{3}\b|\bHTTP\s+\d{3}\b"),
        ("bare status code", r"\b(?:400|401|403|404|409|410|412|422|429|500|502|503|504)\b"),
        ("externalId", r"\bexternal_?Id\b"),
        ("urllib", r"\burllib\b"),
        ("XMLSignature", r"\bXML\s?Signature\b|\bds:Signature\b"),
        ("NameIDFormat", r"\bNameID(?:Format)?\b"),
        ("stack trace", r"\bstack\s?trace\b|\bTraceback\b"),
        ("x509", r"\bx\.?509(?:v3)?\b"),
        ("SAML", r"\bSAML(?:\s?2(?:\.0)?)?\b"),
        ("SCIM", r"\bSCIM\b"),
        ("ACS URL", r"\bACS\b"),
        ("Entity ID", r"\bEntity\s?ID\b"),
        ("OAuth", r"\bOAuth\s?2?\b"),
        ("webhook", r"\bwebhooks?\b"),
        ("payload", r"\bpayloads?\b"),
        ("JSON", r"\bJSON\b"),
        ("XML", r"\bXML\b"),
        ("Base64", r"\bbase64\b"),
        ("endpoint", r"\bendpoints?\b"),
        ("idempotency", r"\bidempoten\w*"),
        ("TLS", r"\bTLS\b"),
        ("5xx/4xx", r"\b[45]xx\b"),
        ("IdP/SP", r"\bIdP\b|\bSP\b"),
        ("API", r"\bAPI\b"),
    )
)


def find_jargon(text: str) -> list[str]:
    hits: list[str] = []
    for label, pattern in JARGON_PATTERNS:
        hits.extend(label for _ in pattern.finditer(text or ""))
    return hits


def score_jargon_free(text: str) -> float:
    """1.0 means zero raw protocol jargon. Each occurrence costs 0.1."""
    hits = len(find_jargon(text))
    return round(max(0.0, 1.0 - 0.1 * hits), 4)


_DASH_RE = re.compile(r"[‒–—―]|\s-{1,2}\s|--")


def has_punctuation_dash(text: str) -> bool:
    return bool(_DASH_RE.search(text or ""))


# --------------------------------------------------------------------------- draft policy


def validate_draft_policy(
    email_body: str,
    verified_root_cause: bool,
    evidence_ids: list[str] | None,
) -> dict[str, Any]:
    """Return a structured, deterministic verdict for a customer email draft."""
    evidence = [e for e in (evidence_ids or []) if isinstance(e, str) and e.strip()]
    words = count_words(email_body)
    _, report = scrub_pii(email_body or "")
    pii = int(report["pii_detected"])
    jargon = score_jargon_free(email_body)

    violations: list[dict[str, str]] = []
    if words > WORD_LIMIT:
        violations.append(
            {"code": "WORD_LIMIT_EXCEEDED", "message": f"Email has {words} words; the limit is {WORD_LIMIT}."}
        )
    if not verified_root_cause:
        violations.append(
            {"code": "UNVERIFIED_ROOT_CAUSE", "message": "Root cause is not verified by a deterministic inspector."}
        )
    if not evidence:
        violations.append({"code": "MISSING_EVIDENCE", "message": "At least one evidence ID is required."})
    if pii > 0:
        violations.append(
            {"code": "PII_LEAK", "message": f"{pii} PII item(s) detected: {', '.join(report['redacted_fields'])}."}
        )

    checks = [
        {
            "id": "word_limit",
            "label": f"Plain-English email is {WORD_LIMIT} words or fewer",
            "passed": words <= WORD_LIMIT,
            "detail": f"{words}/{WORD_LIMIT} words",
        },
        {
            "id": "verified_evidence",
            "label": "Root cause verified with cited evidence",
            "passed": bool(verified_root_cause and evidence),
            "detail": f"{len(evidence)} evidence ID(s); verified={bool(verified_root_cause)}",
        },
        {
            "id": "pii_zero",
            "label": "Zero PII or secrets in the draft",
            "passed": pii == 0,
            "detail": f"{pii} PII item(s) detected",
        },
        {
            "id": "human_gate",
            "label": "Human approval required before any send",
            "passed": True,
            "detail": "Draft only. A named human must approve; zero autonomous sends.",
        },
    ]
    return {
        "allowed": not violations,
        "word_count": words,
        "word_limit": WORD_LIMIT,
        "jargon_free_score": jargon,
        "pii_leak_count": pii,
        "evidence_ids": evidence,
        "violations": violations,
        "checks": checks,
    }
