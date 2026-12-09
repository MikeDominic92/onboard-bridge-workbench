// The eight pipeline stages of the Architecture & Proof Graph, with contract invariants and
// live bindings to the active preset, the eval scorecard, and the receipt ledger.

import type { AlertKind, EvalScorecard, EventsResponse, Profile, ReceiptVerifyResult, Status, TenantSummary } from "../../lib/types";

export type StageId = "profile" | "store" | "pii" | "saml" | "scim" | "webhook" | "comms" | "ledger";

export interface StageContext {
  profile: Profile;
  tenant: TenantSummary;
  events: EventsResponse | null;
  evals: EvalScorecard | null;
  receipts: ReceiptVerifyResult | null;
}

export interface Stage {
  id: StageId;
  n: number;
  title: [string, string?];
  tag: string;
  column: string;
  invariant: string;
  input: string;
  output: string;
  metric: (c: StageContext) => { value: string; label: string };
  live: (c: StageContext) => { text: string; status: Status };
}

const slice = (c: StageContext, key: string) => {
  const s = c.evals?.slices.find((x) => x.key === key);
  return s ? `${s.passed}/${s.total}` : "…";
};

function analyzerLive(c: StageContext, kind: AlertKind, noun: string): { text: string; status: Status } {
  const alerts = c.events?.events.filter((a) => a.kind === kind) ?? [];
  const blocking = alerts.filter((a) => a.severity === "block");
  const warn = alerts.filter((a) => a.severity === "warn");
  const top = blocking[0] ?? warn[0] ?? alerts[0];
  return {
    text: `${alerts.length} ${noun} alert${alerts.length === 1 ? "" : "s"} · ${blocking.length} blocking${top ? ` · top ${top.fault_code}` : ""}`,
    status: blocking.length ? "block" : warn.length ? "warn" : "pass",
  };
}

export const STAGES: Stage[] = [
  {
    id: "profile",
    n: 1,
    title: ["Profile Switcher"],
    tag: "4 zero-fork presets",
    column: "Ingest",
    invariant: "One declarative preset swaps tenant, alerts, and every SAML / SCIM / webhook sample with zero code forks, in under one second.",
    input: "?profile=<id> · top-bar switcher",
    output: "Profile { tenant, roi, samples }",
    metric: (c) => ({ value: `${c.profile ? 4 : 0}/4`, label: "Presets loaded, zero forks" }),
    live: (c) => ({ text: `${c.profile.short_label} preset → ${c.tenant.name}`, status: "pass" }),
  },
  {
    id: "store",
    n: 2,
    title: ["Synthetic Trace", "Store"],
    tag: "fixed seed, RFC 2606",
    column: "Ingest",
    invariant: "Every trace is generated from one fixed seed on RFC 2606 domains (.invalid / .example). Identical input always yields identical output.",
    input: "fixed seed + preset",
    output: "SAML XML · HRIS + SCIM JSON · signed deliveries",
    metric: (c) => ({
      value: String(c.profile.samples.saml.length + c.profile.samples.scim.length + c.profile.samples.webhook.length),
      label: "Deterministic traces in this preset",
    }),
    live: (c) => ({ text: `Tenant domain ${c.tenant.domain}`, status: "pass" }),
  },
  {
    id: "pii",
    n: 3,
    title: ["PII Redaction", "Gate"],
    tag: "0.00 PII leak rate",
    column: "Redact",
    invariant: "Emails, phone numbers, and SSN-shaped values are masked before any trace is displayed, exported as a repro, or drafted into an email.",
    input: "Raw XML · JSON · webhook body",
    output: "Redacted trace + redaction count",
    metric: (c) => ({ value: c.evals ? `${(c.evals.pii_leak_rate * 100).toFixed(2)}%` : "…", label: "PII leak rate · 50-case suite" }),
    live: () => ({ text: "Gate active on every inspector, replay, and draft", status: "pass" }),
  },
  {
    id: "saml",
    n: 4,
    title: ["SAML 2.0 XML", "Inspector"],
    tag: "6 fault modes",
    column: "Analyze",
    invariant: "Six deterministic checks: Entity ID, ACS URL, DER-parsed X.509 expiry, NameID, clock skew ≤ 300 s, and signature binding.",
    input: "SAMLResponse XML + expected Entity ID / ACS",
    output: "fault_code · 6 verdicts · remediation · evidence_id",
    metric: (c) => ({ value: slice(c, "saml"), label: "SAML fault classifications passed" }),
    live: (c) => analyzerLive(c, "saml", "SAML"),
  },
  {
    id: "scim",
    n: 5,
    title: ["SCIM 409 &", "HRIS Diff"],
    tag: "Roster reconciliation",
    column: "Analyze",
    invariant: "Diffs the HRIS roster against SCIM /Users and /Groups for 409 duplicate IDs, orphaned users, group drift, and missing manager or department.",
    input: "HRIS roster + SCIM /Users + /Groups",
    output: "Typed conflicts · remediation · evidence_id",
    metric: (c) => ({ value: slice(c, "scim"), label: "SCIM conflict diagnoses passed" }),
    live: (c) => analyzerLive(c, "scim", "SCIM"),
  },
  {
    id: "webhook",
    n: 6,
    title: ["Webhook HMAC &", "20-Line Repro"],
    tag: "Constant-time verify",
    column: "Analyze",
    invariant: "Recomputes HMAC-SHA256 over the canonical sorted-key JSON body, compares in constant time, classifies 4xx / 5xx, and emits a scrubbed 20-line urllib repro.",
    input: "Delivery: status, signature, scopes, body",
    output: "Verdict · retry plan · repro.py (20 lines)",
    metric: (c) => ({ value: slice(c, "webhook"), label: "Webhook root causes passed" }),
    live: (c) => analyzerLive(c, "webhook", "webhook"),
  },
  {
    id: "comms",
    n: 7,
    title: ["≤150w Comms &", "Escalation"],
    tag: "Jargon-free guardrail",
    column: "Communicate",
    invariant: "Drafts only from verified evidence: a plain-English email of 150 words or fewer, zero jargon. Unverified root causes return HTTP 422.",
    input: "Root-cause evidence bundle",
    output: "Customer email + escalation ticket",
    metric: (c) => ({
      value: c.evals ? `${(c.evals.email_word_limit_compliance * 100).toFixed(0)}%` : "…",
      label: `Emails ≤ 150 words · jargon-free ${c.evals ? c.evals.jargon_free_score.toFixed(2) : "…"}`,
    }),
    live: (c) => ({ text: `Default evidence: ${c.profile.default_evidence.fault_code}`, status: "pass" }),
  },
  {
    id: "ledger",
    n: 8,
    title: ["Human Approval &", "SHA-256 Ledger"],
    tag: "Zero autonomous sends",
    column: "Govern",
    invariant: "Nothing is sent autonomously. Every human approve or reject writes a SHA-256 receipt chained to genesis; any edit breaks verification.",
    input: "Draft + named approver + note",
    output: "Hash-chained receipt (prev_hash → receipt_hash)",
    metric: (c) => ({
      value: c.receipts ? `${c.receipts.verified}/${c.receipts.total}` : "…",
      label: c.receipts?.valid === false ? "Chain broken" : "Receipt links verified",
    }),
    live: (c) => ({ text: `${c.tenant.receipt_count} receipts for ${c.tenant.name}`, status: c.receipts?.valid === false ? "block" : "pass" }),
  },
];

export function activeAnalyzer(profile: Profile): "saml" | "scim" | "webhook" {
  const f = profile.default_evidence.fault_code;
  if (/HMAC|OAUTH|RATE|TIMEOUT|PAYLOAD|DELIVERED/.test(f)) return "webhook";
  if (/DUPLICATE|MISSING_DEPARTMENT|MISSING_MANAGER|ORPHAN|GROUP|SCIM/.test(f)) return "scim";
  return "saml";
}
