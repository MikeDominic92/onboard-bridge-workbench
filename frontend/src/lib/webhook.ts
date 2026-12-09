// Webhook replay: HMAC-SHA256 verification (WebCrypto), HTTP fault classification,
// retry strategy, and a scrubbed 20-line Python urllib minimal repro script.

import { hmacSha256Hex } from "./crypto";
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
    text: "401 Unauthorized: HMAC-SHA256 signature mismatch (sender and receiver hold different signing secrets, or the body was re-serialized before signing).",
    retry: "Do not retry: a 401 is not transient. Rotate both ends to the same secret, sign the raw body bytes, then replay once.",
  },
  OAUTH_SCOPE_MISSING: {
    status: "block",
    text: "403 Forbidden: the OAuth token is valid but lacks a required scope for this connector.",
    retry: "Do not retry. Re-consent the connector with the missing scopes, mint a new token, then replay once.",
  },
  RATE_LIMITED_RETRY_BACKOFF: {
    status: "warn",
    text: "429 Too Many Requests: receiver throttled the burst.",
    retry: "Honor Retry-After; otherwise exponential backoff 1s → 2s → 4s → 8s (cap 30s) with ±20% jitter, max 5 attempts, then dead-letter.",
  },
  UPSTREAM_TIMEOUT_502: {
    status: "warn",
    text: "502 Bad Gateway: receiver's upstream app timed out behind its proxy.",
    retry: "Transient: retry with exponential backoff 2s → 4s → 8s (cap 30s) and an idempotency key so the assignment is not double-created.",
  },
  GATEWAY_TIMEOUT_504: {
    status: "warn",
    text: "504 Gateway Timeout: the downstream completion callback exceeded the gateway deadline.",
    retry: "Retry with backoff 5s → 15s → 45s, and move slow callbacks to an async acknowledge-then-process pattern (respond 202 within 3s).",
  },
  PAYLOAD_REJECTED_400: {
    status: "block",
    text: "400 Bad Request: receiver rejected the payload schema.",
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
  // Native constant-time MAC comparison: crypto.subtle.verify, never string equality.
  const receivedBytes = hexToBytes(received);
  const key = await importHmacKey(signingSecret, "SHA-256");
  const match =
    receivedBytes !== null &&
    receivedBytes.length === 32 &&
    (await crypto.subtle.verify("HMAC", key, receivedBytes as BufferSource, new TextEncoder().encode(body) as BufferSource));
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

/* ================================================================ Multi-provider verifier */
// Every verdict below comes from crypto.subtle.verify(): the browser compares the MAC in
// constant time. Raw provider modes sign the exact textarea bytes; nothing is re-serialized.

export type Provider = "canonical" | "stripe" | "github" | "helpscout";

export const STRIPE_TOLERANCE_S = 300;
/** Demo receiver clock: 2026-12-07T15:00:00Z. */
export const DEMO_NOW_EPOCH = "1796655600";

export interface ProviderSpec {
  id: Provider;
  label: string;
  header: string;
  algorithm: "HMAC-SHA256" | "HMAC-SHA1";
  encoding: "hex" | "base64";
  signs: string;
}

export const PROVIDERS: Record<Provider, ProviderSpec> = {
  canonical: { id: "canonical", label: "OnboardBridge canonical", header: "X-Signature-256", algorithm: "HMAC-SHA256", encoding: "hex", signs: "sorted-key canonical JSON of the body" },
  stripe: { id: "stripe", label: "Stripe", header: "Stripe-Signature", algorithm: "HMAC-SHA256", encoding: "hex", signs: "`${t}.${rawBody}`" },
  github: { id: "github", label: "GitHub", header: "X-Hub-Signature-256", algorithm: "HMAC-SHA256", encoding: "hex", signs: "raw body bytes" },
  helpscout: { id: "helpscout", label: "Help Scout", header: "X-HelpScout-Signature", algorithm: "HMAC-SHA1", encoding: "base64", signs: "raw body bytes" },
};

export interface KnownAnswer {
  provider: Provider;
  label: string;
  secret: string;
  body: string;
  header: string;
  timestamp: string;
}

/** Known-answer vectors. GitHub's is the published one from its webhook validation docs. */
export const KNOWN_ANSWERS: Record<Provider, KnownAnswer> = {
  canonical: {
    provider: "canonical",
    label: "Load canonical vector",
    secret: "demo-signing-key-larkspur-0001",
    body: '{\n  "event": "assignment.created",\n  "tenant": "larkspur-health.invalid",\n  "assignment_id": "asg_20261207_0042",\n  "learner": {\n    "external_id": "WD-100206"\n  }\n}',
    header: "sha256=6bf88c917c1a9e99747e2288a74d30090ddd6f54f65ba673af64cfae5e580b2b",
    timestamp: DEMO_NOW_EPOCH,
  },
  stripe: {
    provider: "stripe",
    label: "Load Stripe vector",
    secret: "whsec_demo_larkspur20261207",
    body: '{"id":"evt_demo_20261207","type":"invoice.paid","data":{"object":{"customer":"cus_demo_larkspur","amount_paid":48000}}}',
    header: "t=1796655558,v1=400e049494537520821411b0318264075207478f4b2441310444feff85315314",
    timestamp: DEMO_NOW_EPOCH,
  },
  github: {
    provider: "github",
    label: "Load GitHub Golden Vector",
    secret: "It's a Secret to Everybody",
    body: "Hello, World!",
    header: "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
    timestamp: DEMO_NOW_EPOCH,
  },
  helpscout: {
    provider: "helpscout",
    label: "Load Help Scout vector",
    secret: "hs_demo_secret_cedarpine",
    body: '{"id":20261207,"type":"convo.created","mailbox":{"id":4021},"customer":{"email":"riley.ortega@cedarpine-outfitters.invalid"}}',
    header: "VtISqh1H3xQ2joOLb2OqWXuFv9w=",
    timestamp: DEMO_NOW_EPOCH,
  },
};

export const BEACON_KAT = {
  key: "beacon_demo_key_cedarpine",
  email: "riley.ortega@cedarpine-outfitters.invalid",
  signature: "26104d8a406bdacaa60120353bd9a22f2e05cdb4fdcd52f4f81ef89ad3bf83a5",
};

const utf8 = new TextEncoder();

export function hexToBytes(hex: string): Uint8Array | null {
  const h = hex.trim().toLowerCase();
  if (!/^[0-9a-f]*$/.test(h) || h.length % 2 !== 0 || h.length === 0) return null;
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function b64ToBytes(b64: string): Uint8Array | null {
  const clean = b64.trim();
  if (!/^[A-Za-z0-9+/]+=*$/.test(clean)) return null;
  try {
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

const bytesHex = (b: ArrayBuffer | Uint8Array) => Array.from(b instanceof Uint8Array ? b : new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
const bytesB64 = (b: ArrayBuffer) => {
  let bin = "";
  for (const x of new Uint8Array(b)) bin += String.fromCharCode(x);
  return btoa(bin);
};

export function hmacHash(provider: Provider): "SHA-256" | "SHA-1" {
  return PROVIDERS[provider].algorithm === "HMAC-SHA1" ? "SHA-1" : "SHA-256";
}

export function importHmacKey(secret: string, hash: "SHA-256" | "SHA-1", extractable = false): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", utf8.encode(secret), { name: "HMAC", hash }, extractable, ["sign", "verify"]);
}

export interface ProviderVerifyResult {
  provider: Provider;
  valid: boolean;
  algorithm: string;
  body_bytes: number;
  body_sha256: string;
  trailing_newline: boolean;
  signed_preview: string;
  signed_bytes: number;
  expected_header: string;
  candidates: number;
  replay: { age_s: number; within: boolean } | null;
  problems: string[];
}

interface ParsedHeader {
  sigs: Uint8Array[];
  t: string | null;
  problems: string[];
}

function parseHeader(provider: Provider, header: string): ParsedHeader {
  const h = header.trim();
  const problems: string[] = [];
  if (!h) return { sigs: [], t: null, problems: [`${PROVIDERS[provider].header} header is empty.`] };
  if (provider === "stripe") {
    const parts = h.split(",").map((p) => p.trim().split("=") as [string, string?]);
    const t = parts.find(([k]) => k === "t")?.[1] ?? null;
    const sigs = parts.filter(([k]) => k === "v1").map(([, v]) => hexToBytes(v ?? "")).filter((x): x is Uint8Array => x !== null);
    if (!t || !/^\d+$/.test(t)) problems.push("Stripe-Signature has no numeric t= timestamp.");
    if (sigs.length === 0) problems.push("Stripe-Signature has no hex v1= signature.");
    return { sigs, t, problems };
  }
  if (provider === "helpscout") {
    const b = b64ToBytes(h);
    if (!b) problems.push("X-HelpScout-Signature is not Base64.");
    else if (b.length !== 20) problems.push(`HMAC-SHA1 is 20 bytes; header decodes to ${b.length}.`);
    return { sigs: b ? [b] : [], t: null, problems };
  }
  const m = /^sha256=([0-9a-fA-F]+)$/.exec(h);
  if (!m) problems.push(`${PROVIDERS[provider].header} must look like sha256=<64 hex chars>.`);
  const b = m ? hexToBytes(m[1] as string) : null;
  if (m && (!b || b.length !== 32)) problems.push("SHA-256 HMAC must be 64 hex characters.");
  return { sigs: b ? [b] : [], t: null, problems };
}

/** The exact bytes the provider signs, built from the untouched textarea string. */
export function signedPayload(provider: Provider, rawBody: string, t: string | null): string {
  if (provider === "stripe") return `${t ?? ""}.${rawBody}`;
  if (provider === "canonical") return signingInput(rawBody);
  return rawBody;
}

export async function verifyProvider(opts: {
  provider: Provider;
  secret: string;
  body: string;
  header: string;
  now: string;
  key?: CryptoKey | null;
}): Promise<ProviderVerifyResult> {
  const { provider, body } = opts;
  const bodyBytes = utf8.encode(body);
  const bodySha = bytesHex(await crypto.subtle.digest("SHA-256", bodyBytes as BufferSource));
  const parsed = parseHeader(provider, opts.header);
  const t = provider === "stripe" ? (parsed.t ?? opts.now) : null;
  const payload = signedPayload(provider, body, t);
  const payloadBytes = utf8.encode(payload);
  const hash = hmacHash(provider);
  const problems = [...parsed.problems];
  if (!opts.key && !opts.secret) problems.push("Signing secret is empty.");
  const key = opts.key ?? (opts.secret ? await importHmacKey(opts.secret, hash) : null);
  let valid = false;
  if (key) {
    for (const sig of parsed.sigs) {
      if (await crypto.subtle.verify("HMAC", key, sig as BufferSource, payloadBytes as BufferSource)) {
        valid = true;
        break;
      }
    }
  }
  let expected = "";
  if (opts.secret) {
    const signer = await importHmacKey(opts.secret, hash);
    const mac = await crypto.subtle.sign("HMAC", signer, payloadBytes as BufferSource);
    expected =
      provider === "stripe" ? `t=${t},v1=${bytesHex(mac)}` : provider === "helpscout" ? bytesB64(mac) : `sha256=${bytesHex(mac)}`;
  } else if (opts.key) {
    expected = "(vault key is non-extractable; expected MAC is not displayed)";
  }
  let replay: ProviderVerifyResult["replay"] = null;
  if (provider === "stripe" && parsed.t && /^\d+$/.test(opts.now)) {
    const age = Number(opts.now) - Number(parsed.t);
    replay = { age_s: age, within: Math.abs(age) <= STRIPE_TOLERANCE_S };
    if (!replay.within) problems.push(`Timestamp is ${age}s from the receiver clock; Stripe's default tolerance is ${STRIPE_TOLERANCE_S}s (replay protection).`);
  }
  if (!valid && parsed.sigs.length > 0 && key) {
    problems.push(
      /\n$/.test(body)
        ? "MAC mismatch. The body ends with a newline: if the sender signed it without one, that single byte breaks the signature."
        : provider === "canonical"
          ? "MAC mismatch: the secret differs, or the sender signed bytes other than the canonical JSON."
          : "MAC mismatch: wrong secret, or the body was re-serialized (pretty-printed, re-ordered, or re-encoded) after signing.",
    );
  }
  return {
    provider,
    valid: valid && (replay ? replay.within : true),
    algorithm: PROVIDERS[provider].algorithm,
    body_bytes: bodyBytes.length,
    body_sha256: bodySha,
    trailing_newline: /\n$/.test(body),
    signed_preview: payload.length > 160 ? `${payload.slice(0, 157)}...` : payload,
    signed_bytes: payloadBytes.length,
    expected_header: expected,
    candidates: parsed.sigs.length,
    replay,
    problems,
  };
}

/** Help Scout Beacon secure mode: HMAC-SHA256 hex of the customer email, keyed by the Beacon secret. */
export async function verifyBeacon(key: string, email: string, signature: string): Promise<{ valid: boolean; expected: string }> {
  if (!key) return { valid: false, expected: "" };
  const k = await importHmacKey(key, "SHA-256");
  const data = utf8.encode(email.trim());
  const expected = bytesHex(await crypto.subtle.sign("HMAC", k, data as BufferSource));
  const sig = hexToBytes(signature);
  const valid = sig !== null && sig.length === 32 && (await crypto.subtle.verify("HMAC", k, sig as BufferSource, data as BufferSource));
  return { valid, expected };
}
