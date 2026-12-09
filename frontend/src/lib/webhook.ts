// Webhook replay: HMAC-SHA256 verification (WebCrypto), HTTP fault classification,
// retry strategy, and a scrubbed 20-line Python urllib minimal repro script.

import { hmacSha256Hex, timingSafeEqual } from "./crypto";
import { redactPii } from "./redact";
import type { Status, WebhookFaultCode, WebhookReplayRequest, WebhookReplayResult } from "./types";

export const REPRO_LINE_TARGET = 20;

/** Signing scheme shared with backend/app/services/webhook_replay.py (live FastAPI). */
export const SIGNING_SCHEME = '"sha256=" + hex(canonical JSON body)';

/** Canonical JSON: recursively sorted keys, no whitespace (Python `json.dumps(sort_keys=True, separators=(",", ":"))`). */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) =>
    v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : v,
  );
}

/**
 * HMAC-SHA256 signing input: the canonical JSON body, exactly as the live backend computes it
 * (`canonical_body`). A body that is not valid JSON is signed as its raw text, as on the server.
 */
export function signingInput(payload: string): string {
  try {
    return canonicalJson(JSON.parse(payload));
  } catch {
    return payload;
  }
}

const CLASSIFICATION: Record<WebhookFaultCode, { status: Status; text: string; retry: string }> = {
  DELIVERED_OK: {
    status: "pass",
    text: "2xx accepted; signature verified.",
    retry: "No retry needed. Keep idempotency keys on so a duplicate delivery stays harmless.",
  },
  HMAC_SIGNATURE_MISMATCH: {
    status: "block",
    text: "401 Unauthorized — HMAC-SHA256 signature mismatch (sender and receiver hold different signing secrets, or the body was re-serialized before signing).",
    retry: "Do not retry: a 401 is not transient. Rotate both ends to the same secret, sign the raw body bytes, then replay once.",
  },
  OAUTH_SCOPE_MISSING: {
    status: "block",
    text: "403 Forbidden — the OAuth token is valid but lacks a required scope for this connector.",
    retry: "Do not retry. Re-consent the connector with the missing scopes, mint a new token, then replay once.",
  },
  RATE_LIMITED_RETRY_BACKOFF: {
    status: "warn",
    text: "429 Too Many Requests — receiver throttled the burst.",
    retry: "Honor Retry-After; otherwise exponential backoff 1s → 2s → 4s → 8s (cap 30s) with ±20% jitter, max 5 attempts, then dead-letter.",
  },
  UPSTREAM_TIMEOUT_502: {
    status: "warn",
    text: "502 Bad Gateway — receiver's upstream app timed out behind its proxy.",
    retry: "Transient: retry with exponential backoff 2s → 4s → 8s (cap 30s) and an idempotency key so the assignment is not double-created.",
  },
  GATEWAY_TIMEOUT_504: {
    status: "warn",
    text: "504 Gateway Timeout — the downstream completion callback exceeded the gateway deadline.",
    retry: "Retry with backoff 5s → 15s → 45s, and move slow callbacks to an async acknowledge-then-process pattern (respond 202 within 3s).",
  },
  PAYLOAD_REJECTED_400: {
    status: "block",
    text: "400 Bad Request — receiver rejected the payload schema.",
    retry: "Do not retry unchanged. Fix the payload field causing validation failure, then replay once.",
  },
};

export function classifyWebhook(httpStatus: number, signatureMatch: boolean, missingScopes: string[]): WebhookFaultCode {
  if (!signatureMatch || httpStatus === 401) return "HMAC_SIGNATURE_MISMATCH";
  if (httpStatus === 403 || missingScopes.length > 0) return "OAUTH_SCOPE_MISSING";
  if (httpStatus === 429) return "RATE_LIMITED_RETRY_BACKOFF";
  if (httpStatus === 502) return "UPSTREAM_TIMEOUT_502";
  if (httpStatus === 504) return "GATEWAY_TIMEOUT_504";
  if (httpStatus >= 400 && httpStatus < 500) return "PAYLOAD_REJECTED_400";
  if (httpStatus >= 500) return "UPSTREAM_TIMEOUT_502";
  return "DELIVERED_OK";
}

const pyStr = (s: string) => `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
const pyBytes = (s: string) => `'${s.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'.encode()`;

export function buildPythonRepro(opts: {
  evidenceId: string;
  fault: WebhookFaultCode;
  url: string;
  payload: string;
  timestamp: string;
  receivedSignature: string;
  grantedScopes: string[];
  requiredScopes: string[];
}): string {
  const lines = [
    "#!/usr/bin/env python3",
    `"""OnboardBridge repro ${opts.evidenceId}: ${opts.fault}. Synthetic .invalid data; secrets scrubbed."""`,
    "import hashlib, hmac, os, time, urllib.error, urllib.request",
    `URL = ${pyStr(opts.url)}`,
    `SECRET = os.environ.get("WEBHOOK_SIGNING_SECRET", "replace-with-test-secret").encode()`,
    `BODY = ${pyBytes(opts.payload)}`,
    `TS = ${pyStr(opts.timestamp)}`,
    `SCOPES = ${pyStr(opts.grantedScopes.join(" "))}  # required: ${opts.requiredScopes.join(" ") || "none"}`,
    `SIG = hmac.new(SECRET, BODY, hashlib.sha256).hexdigest()  # canonical sorted-key JSON body`,
    `RECEIVED = ${pyStr(opts.receivedSignature)}  # seen on the failing delivery (pre-redaction body)`,
    `print("hmac_match:", hmac.compare_digest(SIG, RECEIVED))`,
    `HEADERS = {"Content-Type": "application/json", "X-Signature-256": "sha256=" + SIG, "X-Timestamp": TS, "X-OAuth-Scopes": SCOPES}`,
    "for attempt in range(5):",
    "    try:",
    `        with urllib.request.urlopen(urllib.request.Request(URL, BODY, HEADERS, method="POST"), timeout=10) as r:`,
    "            print(attempt, r.status, r.read(200)); break",
    "    except urllib.error.URLError as e:  # HTTPError subclasses URLError",
    `        code = getattr(e, "code", None); print(attempt, code, getattr(e, "reason", e))`,
    "        if code not in (429, 502, 503, 504): break",
    `        time.sleep(min(int((getattr(e, "headers", None) or {}).get("Retry-After") or 2 ** attempt), 30))`,
  ];
  return lines.join("\n") + "\n";
}

export function countLines(script: string): number {
  return script.replace(/\n$/, "").split("\n").length;
}

export async function replayWebhook(
  req: WebhookReplayRequest,
  signingSecret: string,
  evidenceId: string,
): Promise<WebhookReplayResult> {
  const body = signingInput(req.payload);
  const expected = await hmacSha256Hex(signingSecret, body);
  const received = req.received_signature.trim().replace(/^sha256=/i, "").toLowerCase();
  const match = timingSafeEqual(expected, received);
  const missing = req.required_scopes.filter((s) => !req.oauth_scopes.includes(s));
  const fault = classifyWebhook(req.http_status, match, missing);
  const redactedPayload = redactPii(body);
  const redactedUrl = redactPii(req.url);
  const script = buildPythonRepro({
    evidenceId,
    fault,
    url: redactedUrl.text,
    payload: redactedPayload.text,
    timestamp: req.timestamp,
    receivedSignature: received,
    grantedScopes: req.oauth_scopes,
    requiredScopes: req.required_scopes,
  });
  const info = CLASSIFICATION[fault];
  return {
    evidence_id: evidenceId,
    fault_code: fault,
    status: info.status,
    confidence: fault === "DELIVERED_OK" ? 0.95 : 0.97,
    http_status: req.http_status,
    classification: info.text,
    expected_signature: expected,
    received_signature: received,
    signature_match: match,
    constant_time_compare: true,
    missing_scopes: missing,
    retry_strategy: info.retry,
    repro_script: script,
    repro_line_count: countLines(script),
    pii_redactions: redactedPayload.count + redactedUrl.count,
  };
}
