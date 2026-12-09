"""Webhook HMAC verification, HTTP root-cause classification, and a scrubbed
20-line zero-dependency Python ``urllib`` reproduction script."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any

from ..db import canonical_json, sha256_hex
from ..guardrails.policy import scrub_pii, scrub_value

REPRO_LINE_COUNT = 20
SIGNATURE_HEADER = "X-OnboardBridge-Signature"
SAFE_HOST_SUFFIXES = (".invalid", ".example", "example.com", "example.net", "example.org")
FALLBACK_HOST = "webhook-receiver.example"

WEBHOOK_FAULT_CODES = (
    "HMAC_SIGNATURE_MISMATCH",
    "OAUTH_SCOPE_MISMATCH",
    "AUTH_TOKEN_REJECTED",
    "RATE_LIMIT_429_BACKOFF",
    "BAD_PAYLOAD_400",
    "UPSTREAM_GATEWAY_502_504",
    "DELIVERY_OK",
)

CLASSIFICATION = {
    "HMAC_SIGNATURE_MISMATCH": "Receiver rejected the delivery because the HMAC-SHA256 signature does not match the canonical body (secret rotated or body re-serialized).",
    "OAUTH_SCOPE_MISMATCH": "Connector token lacks the OAuth scope the endpoint requires (HTTP 403).",
    "AUTH_TOKEN_REJECTED": "Receiver rejected the bearer credential (HTTP 401) while the HMAC signature itself is valid or absent.",
    "RATE_LIMIT_429_BACKOFF": "Receiver is rate limiting (HTTP 429); deliveries must back off and honor Retry-After.",
    "BAD_PAYLOAD_400": "Receiver rejected the request body as malformed or schema-invalid (HTTP 400).",
    "UPSTREAM_GATEWAY_502_504": "Receiver gateway could not reach its upstream in time (HTTP 502/504); transient and retryable.",
    "DELIVERY_OK": "Delivered with a valid signature and a 2xx response.",
}

RETRY = {
    "HMAC_SIGNATURE_MISMATCH": {"retryable": False, "strategy": "fix_then_replay", "note": "Align the signing secret on both sides, then replay once."},
    "OAUTH_SCOPE_MISMATCH": {"retryable": False, "strategy": "fix_then_replay", "note": "Re-consent the connector with the required scope, then replay once."},
    "AUTH_TOKEN_REJECTED": {"retryable": False, "strategy": "fix_then_replay", "note": "Rotate or refresh the receiver credential, then replay once."},
    "RATE_LIMIT_429_BACKOFF": {"retryable": True, "strategy": "exponential_backoff_with_jitter", "note": "Honor Retry-After when present; otherwise back off exponentially with full jitter."},
    "BAD_PAYLOAD_400": {"retryable": False, "strategy": "fix_then_replay", "note": "Fix the payload mapping; retrying an invalid body will never succeed."},
    "UPSTREAM_GATEWAY_502_504": {"retryable": True, "strategy": "exponential_backoff_with_jitter", "note": "Transient upstream failure; retry with backoff and alert after the final attempt."},
    "DELIVERY_OK": {"retryable": False, "strategy": "none", "note": "No retry needed."},
}

CONFIDENCE = {
    "HMAC_SIGNATURE_MISMATCH": 0.99,
    "OAUTH_SCOPE_MISMATCH": 0.97,
    "AUTH_TOKEN_REJECTED": 0.95,
    "RATE_LIMIT_429_BACKOFF": 0.99,
    "BAD_PAYLOAD_400": 0.96,
    "UPSTREAM_GATEWAY_502_504": 0.97,
    "DELIVERY_OK": 0.99,
}


def canonical_body(payload: Any) -> bytes:
    if isinstance(payload, (bytes, bytearray)):
        payload = payload.decode("utf-8", "replace")
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except (ValueError, TypeError):
            return payload.encode("utf-8")
    return canonical_json(payload).encode("utf-8")


def compute_signature(secret: str, payload: Any) -> str:
    return "sha256=" + hmac.new((secret or "").encode("utf-8"), canonical_body(payload), hashlib.sha256).hexdigest()


def _scope_set(v: Any) -> set[str]:
    if not v:
        return set()
    if isinstance(v, (list, tuple, set)):
        return {str(s).strip() for s in v if str(s).strip()}
    return {s for s in re.split(r"[\s,]+", str(v)) if s}


def safe_url(url: str | None) -> str:
    """Keep RFC 2606 hosts; rewrite anything else to a reserved ``.example`` host."""
    url = (url or "").strip() or f"https://{FALLBACK_HOST}/webhooks"
    m = re.match(r"^(https?)://([^/:?#]+)(:\d+)?([^?#]*)", url)
    if not m:
        return f"https://{FALLBACK_HOST}/webhooks"
    scheme, host, _port, path = m.groups()
    host_l = host.lower()
    if not any(host_l.endswith(s) if s.startswith(".") else (host_l == s or host_l.endswith("." + s)) for s in SAFE_HOST_SUFFIXES):
        host_l = FALLBACK_HOST
    path = scrub_pii(path or "/")[0]
    path = re.sub(r"[^A-Za-z0-9/_.~-]", "", path) or "/"
    return f"{scheme}://{host_l}{path}"


def build_repro_script(target_url: str, payload: Any, fault_code: str) -> str:
    if isinstance(payload, str):
        try:
            payload_obj: Any = json.loads(payload)
        except ValueError:
            payload_obj = payload
    else:
        payload_obj = payload
    safe_payload = scrub_value(payload_obj)
    lines = [
        "#!/usr/bin/env python3",
        '"""OnboardBridge webhook replay repro (synthetic data, stdlib only)."""',
        "import hashlib, hmac, json, os, urllib.error, urllib.request",
        f"URL = {safe_url(target_url)!r}",
        'SECRET = os.environ.get("WEBHOOK_SIGNING_SECRET", "replace-me").encode()',
        f"PAYLOAD = {safe_payload!r}",
        'body = json.dumps(PAYLOAD, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()',
        'sig = "sha256=" + hmac.new(SECRET, body, hashlib.sha256).hexdigest()',
        f'headers = {{"Content-Type": "application/json", "{SIGNATURE_HEADER}": sig}}',
        'req = urllib.request.Request(URL, data=body, headers=headers, method="POST")',
        f'print("expected fault:", {fault_code!r}, "| signature:", sig)',
        "try:",
        "    with urllib.request.urlopen(req, timeout=10) as resp:",
        '        print("status:", resp.status)',
        '        print(resp.read(500).decode("utf-8", "replace"))',
        "except urllib.error.HTTPError as err:",
        '    print("status:", err.code, "retry-after:", err.headers.get("Retry-After"))',
        '    print(err.read(500).decode("utf-8", "replace"))',
        "except urllib.error.URLError as err:",
        '    print("network error (expected for reserved .invalid hosts):", err.reason)',
    ]
    assert len(lines) == REPRO_LINE_COUNT
    script = "\n".join(lines) + "\n"
    # Defense in depth: the script must never carry PII or secrets.
    scrubbed, report = scrub_pii(script)
    return scrubbed if report["pii_detected"] else script


def _retry_strategy(fault: str, retry_after: int | None) -> dict[str, Any]:
    base = dict(RETRY[fault])
    if base["strategy"] == "exponential_backoff_with_jitter":
        first = retry_after if (fault == "RATE_LIMIT_429_BACKOFF" and retry_after) else 2
        schedule = [first * (2**i) for i in range(5)]
        base.update(
            {
                "max_attempts": 5,
                "base_delay_seconds": first,
                "schedule_seconds": schedule,
                "honor_retry_after": fault == "RATE_LIMIT_429_BACKOFF",
                "jitter": "full",
            }
        )
    else:
        base.update({"max_attempts": 1 if base["strategy"] == "fix_then_replay" else 0, "base_delay_seconds": 0, "schedule_seconds": [], "honor_retry_after": False, "jitter": "none"})
    return base


def replay_webhook(
    payload: Any,
    http_status: int,
    signing_secret: str | None = None,
    received_signature: str | None = None,
    target_url: str | None = None,
    oauth_scope_required: Any = None,
    oauth_scope_granted: Any = None,
    retry_after_seconds: int | None = None,
    event_id: str | None = None,
) -> dict[str, Any]:
    status = int(http_status or 0)
    expected = compute_signature(signing_secret or "", payload)
    received = (received_signature or "").strip()
    signature_present = bool(received)
    hmac_valid = signature_present and hmac.compare_digest(expected.encode(), received.encode())

    required = _scope_set(oauth_scope_required)
    granted = _scope_set(oauth_scope_granted)
    scope_gap = sorted(required - granted) if required else []

    if signature_present and not hmac_valid:
        fault = "HMAC_SIGNATURE_MISMATCH"
    elif status == 403 or scope_gap:
        fault = "OAUTH_SCOPE_MISMATCH"
    elif status == 401:
        fault = "AUTH_TOKEN_REJECTED"
    elif status == 429:
        fault = "RATE_LIMIT_429_BACKOFF"
    elif status in (502, 503, 504) or status >= 500:
        fault = "UPSTREAM_GATEWAY_502_504"
    elif 400 <= status < 500:
        fault = "BAD_PAYLOAD_400"
    elif 200 <= status < 300:
        fault = "DELIVERY_OK"
    else:
        fault = "UPSTREAM_GATEWAY_502_504"

    confidence = CONFIDENCE[fault]
    if fault == "BAD_PAYLOAD_400" and status != 400:
        confidence = 0.80
    if fault == "UPSTREAM_GATEWAY_502_504" and status not in (502, 504):
        confidence = 0.85

    classification = CLASSIFICATION[fault]
    if fault == "OAUTH_SCOPE_MISMATCH" and scope_gap:
        classification += f" Missing scope(s): {', '.join(scope_gap)}."
    if fault == "HMAC_SIGNATURE_MISMATCH" and 200 <= status < 300:
        classification += " The receiver accepted it anyway, which means it is not verifying signatures."

    script = build_repro_script(target_url or "", payload, fault)
    _, report = scrub_pii(canonical_body(payload).decode("utf-8", "replace") + "\n" + (target_url or ""))
    evidence_id = "EV-WH-" + sha256_hex(canonical_json({"body": canonical_body(payload).decode("utf-8", "replace"), "status": status, "sig": received}))[:10].upper()

    return {
        "event_id": event_id,
        "delivery_ok": fault == "DELIVERY_OK",
        "hmac_valid": hmac_valid,
        "signature_present": signature_present,
        "expected_signature": expected,
        "received_signature": received or None,
        "http_status": status,
        "fault_code": fault,
        "classification": classification,
        "confidence": confidence,
        "oauth_scope_gap": scope_gap,
        "retry_strategy": _retry_strategy(fault, retry_after_seconds),
        "repro_line_count": sum(1 for line in script.splitlines() if line.strip()),
        "repro_script": script,
        "redaction_report": report,
        "evidence_id": evidence_id,
    }
