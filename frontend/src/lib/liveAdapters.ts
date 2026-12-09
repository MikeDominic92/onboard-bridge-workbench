// Request/response adapters between the workbench contract (./types) and the live FastAPI
// contract (backend/app/main.py). The two engines share scenarios but not vocabularies:
// fault codes, check IDs, and field names differ, so every live call goes through here.
// Each `from*` adapter throws LiveContractError when a required field is missing, so a
// contract drift surfaces as a visible error instead of a silent fallback to the mock engine.

import type {
  AlertEvent,
  CommsApproveRequest,
  CommsApproveResult,
  CommsDraftRequest,
  CommsDraftResult,
  EvalMetric,
  EvalScorecard,
  EventsResponse,
  HrisRecord,
  Profile,
  ProfileId,
  Receipt,
  ReceiptVerifyResult,
  ResetResult,
  SamlCheck,
  SamlCheckId,
  SamlFaultCode,
  SamlInspectRequest,
  SamlInspectResult,
  SamlSample,
  ScimConflict,
  ScimConflictType,
  ScimGroup,
  ScimReconcileRequest,
  ScimReconcileResult,
  ScimSample,
  ScimUser,
  Status,
  TenantSummary,
  WebhookFaultCode,
  WebhookReplayRequest,
  WebhookReplayResult,
  WebhookSample,
} from "./types";
import { seededTriageLatencyS } from "./fixtures";
import { roiCards } from "./roi";
import { SIGNING_SCHEME } from "./webhook";

export class LiveContractError extends Error {
  constructor(endpoint: string, detail: string) {
    super(`Live API ${endpoint} returned an unexpected shape: ${detail}`);
    this.name = "LiveContractError";
  }
}

type Obj = Record<string, unknown>;
const isObj = (x: unknown): x is Obj => typeof x === "object" && x !== null && !Array.isArray(x);

function need(endpoint: string, x: unknown, what = "body"): Obj {
  if (!isObj(x)) throw new LiveContractError(endpoint, `${what} is not an object`);
  return x;
}
function str(endpoint: string, o: Obj, key: string): string {
  const v = o[key];
  if (typeof v !== "string") throw new LiveContractError(endpoint, `"${key}" is not a string`);
  return v;
}
function arr(endpoint: string, o: Obj, key: string): unknown[] {
  const v = o[key];
  if (!Array.isArray(v)) throw new LiveContractError(endpoint, `"${key}" is not an array`);
  return v;
}
const optStr = (o: Obj, key: string, fallback = ""): string => (typeof o[key] === "string" ? (o[key] as string) : fallback);
const optNum = (o: Obj, key: string, fallback = 0): number => (typeof o[key] === "number" ? (o[key] as number) : fallback);
const objs = (v: unknown): Obj[] => (Array.isArray(v) ? v.filter(isObj) : []);
const scopeList = (v: unknown): string[] =>
  Array.isArray(v) ? v.map(String).filter(Boolean) : typeof v === "string" ? v.split(/[\s,]+/).filter(Boolean) : [];

/* ------------------------------------------------------------------ fault vocabulary */

/** Live (backend) fault code → workbench fault code. Codes without an entry pass through unchanged. */
const FAULT_TO_UI: Record<string, string> = {
  // SAML
  VALID: "SAML_OK",
  EXPIRED_X509_CERT: "CERT_EXPIRED",
  MISSING_NAME_ID: "NAMEID_MISSING",
  INVALID_SIGNATURE_OR_XML: "SIGNATURE_INVALID",
  // SCIM
  SYNC_CLEAN: "SCIM_OK",
  SCIM_409_DUPLICATE_EXTERNAL_ID: "DUPLICATE_EXTERNAL_ID_409",
  GROUP_MEMBERSHIP_DRIFT: "GROUP_DRIFT",
  // Webhooks
  DELIVERY_OK: "DELIVERED_OK",
  OAUTH_SCOPE_MISMATCH: "OAUTH_SCOPE_MISSING",
  RATE_LIMIT_429_BACKOFF: "RATE_LIMITED_RETRY_BACKOFF",
  BAD_PAYLOAD_400: "PAYLOAD_REJECTED_400",
  UPSTREAM_GATEWAY_502_504: "UPSTREAM_TIMEOUT_502",
};

/** Workbench fault code → live fault code (the comms drafter only has templates for live codes). */
const FAULT_TO_LIVE: Record<string, string> = {
  ...Object.fromEntries(Object.entries(FAULT_TO_UI).map(([live, ui]) => [ui, live])),
  GATEWAY_TIMEOUT_504: "UPSTREAM_GATEWAY_502_504",
};

export function faultToUi(code: string, httpStatus?: number): string {
  if (code === "UPSTREAM_GATEWAY_502_504" && httpStatus === 504) return "GATEWAY_TIMEOUT_504";
  return FAULT_TO_UI[code] ?? code;
}
export const faultToLive = (code: string): string => FAULT_TO_LIVE[code] ?? code;

/* ------------------------------------------------------------------ severities */

const WEBHOOK_STATUS: Record<string, Status> = {
  DELIVERY_OK: "pass",
  RATE_LIMIT_429_BACKOFF: "warn",
  UPSTREAM_GATEWAY_502_504: "warn",
};

function severityToStatus(sev: string): Status {
  switch (sev) {
    case "critical":
    case "high":
      return "block";
    case "medium":
    case "warning":
      return "warn";
    default:
      return "pass";
  }
}

/* ------------------------------------------------------------------ tenant, profiles, events */

function tenantSummary(endpoint: string, profile: ProfileId, body: Obj, receiptCount: number): TenantSummary {
  const tenant = need(endpoint, body["tenant"], "tenant");
  const summary = isObj(body["summary"]) ? body["summary"] : {};
  const kpis = isObj(summary["kpis"]) ? summary["kpis"] : {};
  const pct = ["saml_health_pct", "scim_sync_rate_pct", "webhook_delivery_pct"].map((k) => kpis[k]).filter((v): v is number => typeof v === "number");
  const health = optStr(tenant, "health_status", "unknown");
  return {
    name: str(endpoint, tenant, "name"),
    domain: str(endpoint, tenant, "domain"),
    idp: optStr(tenant, "primary_idp", "Unknown"),
    hris: optStr(tenant, "hris_source", "Unknown"),
    stage: `Integration ${health}`,
    health_score: pct.length ? Math.round(pct.reduce((a, b) => a + b, 0) / pct.length) : 0,
    open_blockers: optNum(summary, "open_blockers"),
    // The live API records no per-event triage timing, so use the preset's deterministic seeded
    // triage average (the same number the standalone engine shows for this preset).
    avg_triage_latency_s: seededTriageLatencyS(profile),
    receipt_count: receiptCount,
  };
}

function eventsOf(endpoint: string, body: Obj): AlertEvent[] {
  const faults = new Map<string, string>();
  for (const key of ["saml_samples", "scim_samples", "webhook_samples"]) {
    for (const s of objs(body[key])) {
      faults.set(String(s["id"]), faultToUi(optStr(s, "detected_fault", optStr(s, "expected_fault")), optNum(s, "http_status", 0)));
    }
  }
  const rank: Record<Status, number> = { block: 0, warn: 1, pass: 2 };
  return arr(endpoint, body, "events")
    .filter(isObj)
    .map((e): AlertEvent => {
      // ref_type names the inspector that owns the sample; category is a display grouping
      // (e.g. "hris" events point at a SCIM run, "discovery" events at a webhook delivery).
      const kind = optStr(e, "ref_type", optStr(e, "category"));
      if (kind !== "saml" && kind !== "scim" && kind !== "webhook") throw new LiveContractError(endpoint, `unknown event ref_type "${kind}"`);
      const resolved = optStr(e, "status") === "resolved";
      const sampleId = optStr(e, "ref_id");
      return {
        id: str(endpoint, e, "id"),
        kind,
        severity: resolved ? "pass" : severityToStatus(optStr(e, "severity")),
        title: str(endpoint, e, "title"),
        detail: optStr(e, "detail"),
        fault_code: faults.get(sampleId) ?? "UNCLASSIFIED",
        sample_id: sampleId,
        detected_at: str(endpoint, e, "occurred_at"),
        triage_latency_s: null,
      };
    })
    .sort((a, b) => rank[a.severity] - rank[b.severity] || b.detected_at.localeCompare(a.detected_at));
}

export function fromEvents(profile: ProfileId, raw: unknown): EventsResponse {
  const ep = "GET /api/events";
  const body = need(ep, raw);
  return { profile, tenant: tenantSummary(ep, profile, body, objs(body["receipts"]).length), events: eventsOf(ep, body) };
}

function samlSamples(body: Obj): SamlSample[] {
  return objs(body["saml_samples"]).map((s) => ({
    id: String(s["id"]),
    label: optStr(s, "label", String(s["id"])),
    expected_fault: faultToUi(optStr(s, "expected_fault")) as SamlFaultCode,
    xml: optStr(s, "raw_xml"),
    // The workbench field is the IdP entity ID (Issuer); the SP audience is resolved server-side.
    expected_entity_id: optStr(s, "expected_idp_issuer"),
    expected_acs_url: optStr(s, "expected_acs_url"),
    received_at: optStr(s, "reference_time"),
  }));
}

function scimSamples(body: Obj): ScimSample[] {
  return objs(body["scim_samples"]).map((s) => {
    const payload = isObj(s["payload"]) ? s["payload"] : {};
    // Live rows keep every server field (manager, groups, member {value} refs) so a round trip
    // through the JSON editor reconciles exactly what the backend stored; the workbench keys are
    // added alongside for the pre-run counters.
    const roster = objs(payload["hris_roster"]).map(
      (r) => ({ ...r, external_id: optStr(r, "external_id", optStr(r, "employee_id")) }) as unknown as HrisRecord,
    );
    return {
      id: String(s["id"]),
      label: optStr(s, "label", String(s["id"])),
      expected_fault: faultToUi(optStr(s, "expected_fault")) as ScimConflictType,
      hris_roster: roster,
      scim_users: objs(payload["scim_users"]) as unknown as ScimUser[],
      scim_groups: objs(payload["scim_groups"]) as unknown as ScimGroup[],
      department_groups: {},
    };
  });
}

function webhookSamples(body: Obj): WebhookSample[] {
  return objs(body["webhook_samples"]).map((s) => {
    const status = optNum(s, "http_status");
    const retry = optNum(s, "retry_after_seconds", 0);
    return {
      id: String(s["id"]),
      label: optStr(s, "label", String(s["id"])),
      expected_fault: faultToUi(optStr(s, "expected_fault"), status) as WebhookFaultCode,
      url: optStr(s, "target_url"),
      http_status: status,
      received_signature: optStr(s, "received_signature"),
      signing_secret: optStr(s, "signing_secret", optStr(s, "signing_secret_ref")),
      oauth_scopes: scopeList(s["oauth_scope_granted"]),
      required_scopes: scopeList(s["oauth_scope_required"]),
      payload: JSON.stringify(s["payload"] ?? {}, null, 2),
      timestamp: optStr(s, "delivered_at"),
      latency_ms: optNum(s, "latency_ms"),
      attempts: optNum(s, "attempt", 1),
      retry_after_s: retry > 0 ? retry : null,
      signing_scheme: SIGNING_SCHEME,
    };
  });
}

function roiOf(p: Obj, summary: Obj): Profile["roi"] {
  const kpis = isObj(summary["kpis"]) ? summary["kpis"] : isObj(p["kpis"]) ? p["kpis"] : {};
  return roiCards(kpis);
}

/**
 * Live profile: tenant, samples, and ROI come from the API so every analysis replays server-side
 * data; labels and the preset evidence context stay with the workbench preset of the same ID.
 */
export function fromProfile(base: Profile, rawProfile: unknown, rawEvents: unknown): Profile {
  const ep = "GET /api/profiles + /api/events";
  const p = need(ep, rawProfile, "profile");
  const ev = need(ep, rawEvents, "events");
  const summary = isObj(ev["summary"]) ? ev["summary"] : {};
  const samples = { saml: samlSamples(ev), scim: scimSamples(ev), webhook: webhookSamples(ev) };
  if (!samples.saml.length || !samples.scim.length || !samples.webhook.length) {
    throw new LiveContractError(ep, `profile "${base.id}" has no SAML, SCIM, or webhook samples (run POST /api/demo/reset)`);
  }
  const roi = roiOf(p, summary);
  return {
    ...base,
    archetype: optStr(p, "archetype", base.archetype),
    primary_workflow: optStr(p, "tagline", base.primary_workflow),
    tenant: tenantSummary(ep, base.id, ev, objs(ev["receipts"]).length),
    roi: roi.length ? roi : base.roi,
    samples,
  };
}

/* ------------------------------------------------------------------ SAML */

export const toSamlRequest = (req: SamlInspectRequest) => ({
  profile_id: req.profile,
  raw_xml: req.xml,
  expected_idp_issuer: req.expected_entity_id || undefined,
  expected_acs_url: req.expected_acs_url || undefined,
  reference_time: req.received_at || undefined,
});

const SAML_CHECK_ID: Record<string, SamlCheckId> = {
  entity_id: "entity_id",
  acs_url: "acs_url",
  certificate: "cert_expiry",
  name_id: "name_id",
  clock_skew: "clock_skew",
  signature: "signature",
};
const CHECK_STATUS: Record<string, Status> = { pass: "pass", warn: "warn", skip: "warn", fail: "block" };

function samlExpectedObserved(id: SamlCheckId, req: SamlInspectRequest, x: Obj): [string, string] {
  const s = (k: string) => (x[k] === null || x[k] === undefined || x[k] === "" ? "(absent)" : String(x[k]));
  switch (id) {
    case "entity_id":
      return [req.expected_entity_id || "(tenant configuration)", `Issuer ${s("issuer")} · Audience ${s("audience")}`];
    case "acs_url":
      return [req.expected_acs_url || "(tenant configuration)", `Destination ${s("destination")} · Recipient ${s("recipient")}`];
    case "cert_expiry":
      return [`NotAfter after ${req.received_at || "reference time"}`, s("cert_not_after")];
    case "name_id":
      return ["Non-empty Subject NameID", s("name_id")];
    case "clock_skew":
      return ["≤ 300 s skew", typeof x["clock_skew_seconds"] === "number" ? `${x["clock_skew_seconds"]} s` : "(absent)"];
    case "signature":
      return ["<ds:Signature> present and decodable", x["signature_present"] ? s("signature_algorithm") : "(absent)"];
  }
}

export function fromSaml(req: SamlInspectRequest, raw: unknown): SamlInspectResult {
  const ep = "POST /api/saml/inspect";
  const body = need(ep, raw);
  const extracted = isObj(body["extracted"]) ? body["extracted"] : {};
  const primary = str(ep, body, "primary_fault");
  const checks: SamlCheck[] = [];
  for (const c of objs(arr(ep, body, "checks"))) {
    const rawId = optStr(c, "id");
    const status = CHECK_STATUS[optStr(c, "status")] ?? "warn";
    const id = SAML_CHECK_ID[rawId];
    if (!id) {
      // Only surface the XML well-formedness gate when it fails; otherwise it is implied.
      if (status === "block") {
        checks.push({ id: rawId as SamlCheckId, label: optStr(c, "label", rawId), status, expected: "Well-formed XML, no DTD", observed: "Rejected", detail: optStr(c, "detail") });
      }
      continue;
    }
    const [expected, observed] = samlExpectedObserved(id, req, extracted);
    checks.push({ id, label: optStr(c, "label", id), status, expected, observed, detail: optStr(c, "detail") });
  }
  const metadata: Record<string, string> = {};
  for (const [k, v] of Object.entries(extracted)) if (v !== null && v !== undefined && v !== "") metadata[k] = String(v);
  const report = isObj(body["redaction_report"]) ? body["redaction_report"] : {};
  const severity = optStr(body, "severity");
  return {
    evidence_id: str(ep, body, "evidence_id"),
    fault_code: faultToUi(primary) as SamlFaultCode,
    status: primary === "VALID" ? "pass" : severity === "medium" ? "warn" : "block",
    confidence: optNum(body, "confidence"),
    checks,
    metadata,
    remediation: Array.isArray(body["remediation_steps"]) ? body["remediation_steps"].map(String) : [],
    pii_redactions: optNum(report, "pii_detected"),
    redacted_xml: optStr(report, "scrubbed_xml", req.xml),
  };
}

/* ------------------------------------------------------------------ SCIM */

export const toScimRequest = (req: ScimReconcileRequest) => ({
  profile_id: req.profile,
  hris_roster: req.hris_roster,
  scim_users: req.scim_users,
  scim_groups: req.scim_groups,
});

const SCIM_TITLE: Record<string, string> = {
  SCIM_409_DUPLICATE_EXTERNAL_ID: "409 Duplicate External ID",
  ORPHANED_DEPROVISIONED_USER: "Orphaned Deprovisioned User",
  MISSING_MANAGER_ID: "Missing Manager ID",
  MISSING_DEPARTMENT: "Missing Department",
  GROUP_MEMBERSHIP_DRIFT: "Group Drift",
};
const SCIM_STATUS: Record<string, Status> = { healthy: "pass", warning: "warn", blocked: "block" };

export function fromScim(req: ScimReconcileRequest, raw: unknown): ScimReconcileResult {
  const ep = "POST /api/scim/reconcile";
  const body = need(ep, raw);
  const summary = need(ep, body["summary"], "summary");
  const conflicts: ScimConflict[] = objs(arr(ep, body, "conflicts")).map((c, i) => {
    const code = optStr(c, "fault_code");
    const subject = [optStr(c, "employee_id"), optStr(c, "email")].filter(Boolean).join(" · ");
    return {
      id: `C-${String(i + 1).padStart(2, "0")}`,
      type: faultToUi(code) as ScimConflict["type"],
      title: SCIM_TITLE[code] ?? code,
      http_status: typeof c["http_equivalent"] === "number" ? (c["http_equivalent"] as number) : null,
      severity: severityToStatus(optStr(c, "severity")),
      subject: subject || "(directory)",
      detail: optStr(c, "detail"),
      remediation: optStr(c, "recommended_action"),
    };
  });
  const active = (rows: unknown[], test: (r: Obj) => boolean) => rows.filter(isObj).filter(test).length;
  return {
    evidence_id: str(ep, body, "evidence_id"),
    fault_code: faultToUi(str(ep, body, "primary_fault")) as ScimConflictType,
    status: SCIM_STATUS[optStr(body, "status")] ?? (conflicts.length ? "warn" : "pass"),
    confidence: optNum(body, "confidence"),
    summary: {
      hris_records: optNum(summary, "hris_count", req.hris_roster.length),
      hris_active: active(req.hris_roster, (r) => String(r["status"] ?? "active").toLowerCase() === "active"),
      scim_users: optNum(summary, "scim_user_count", req.scim_users.length),
      scim_active: active(req.scim_users, (u) => u["active"] !== false),
      scim_groups: req.scim_groups.length,
      conflicts: optNum(summary, "conflicts_count", conflicts.length),
    },
    conflicts,
  };
}

/* ------------------------------------------------------------------ webhooks */

export const toWebhookRequest = (req: WebhookReplayRequest) => ({
  profile_id: req.profile,
  // event_id lets the server supply the stored signing secret and Retry-After; every field the
  // operator can edit is sent explicitly and overrides the stored delivery.
  event_id: req.sample_id || undefined,
  payload: req.payload,
  http_status: req.http_status,
  received_signature: req.received_signature,
  target_url: req.url,
  oauth_scope_required: req.required_scopes.join(" "),
  oauth_scope_granted: req.oauth_scopes.join(" "),
});

function retryText(r: unknown): string {
  if (typeof r === "string") return r;
  if (!isObj(r)) return "";
  const note = optStr(r, "note");
  const schedule = Array.isArray(r["schedule_seconds"]) ? r["schedule_seconds"].map(Number) : [];
  if (!schedule.length) return note;
  const jitter = optStr(r, "jitter", "none");
  const parts = [`Schedule ${schedule.map((s) => `${s}s`).join(" → ")}`, `max ${optNum(r, "max_attempts", schedule.length)} attempts`];
  if (jitter !== "none") parts.push(`${jitter} jitter`);
  if (r["honor_retry_after"]) parts.push("honors Retry-After");
  return `${note} ${parts.join(", ")}.`.trim();
}

export function fromWebhook(raw: unknown): WebhookReplayResult {
  const ep = "POST /api/webhooks/replay";
  const body = need(ep, raw);
  const live = str(ep, body, "fault_code");
  const status = optNum(body, "http_status");
  const report = isObj(body["redaction_report"]) ? body["redaction_report"] : {};
  const script = str(ep, body, "repro_script");
  return {
    evidence_id: str(ep, body, "evidence_id"),
    fault_code: faultToUi(live, status) as WebhookFaultCode,
    status: WEBHOOK_STATUS[live] ?? "block",
    confidence: optNum(body, "confidence"),
    http_status: status,
    classification: optStr(body, "classification"),
    expected_signature: str(ep, body, "expected_signature"),
    received_signature: optStr(body, "received_signature"),
    signature_match: body["hmac_valid"] === true,
    constant_time_compare: true, // server compares with hmac.compare_digest
    missing_scopes: scopeList(body["oauth_scope_gap"]),
    retry_strategy: retryText(body["retry_strategy"]),
    repro_script: script,
    repro_line_count: optNum(body, "repro_line_count", script.replace(/\n$/, "").split("\n").length),
    pii_redactions: optNum(report, "pii_detected"),
  };
}

/* ------------------------------------------------------------------ comms */

export const toDraftRequest = (req: CommsDraftRequest) => ({
  profile_id: req.profile,
  fault_code: faultToLive(req.fault_code),
  verified_root_cause: req.root_cause_verified,
  evidence_ids: req.evidence_ids,
});

const DRAFT_SEVERITY = new Set(["P1", "P2", "P3"]);

export function fromDraft(req: CommsDraftRequest, raw: unknown): CommsDraftResult {
  const ep = "POST /api/comms/draft";
  const body = need(ep, raw);
  const email = need(ep, body["customer_email"], "customer_email");
  const esc = need(ep, body["engineering_escalation"], "engineering_escalation");
  const draftId = str(ep, body, "draft_id");
  const sev = optStr(esc, "severity", "P3");
  const fault = faultToUi(optStr(body, "fault_code", faultToLive(req.fault_code)));
  return {
    draft_id: draftId,
    email: {
      subject: str(ep, email, "subject"),
      body: str(ep, email, "body"),
      word_count: optNum(email, "word_count"),
      jargon_free_score: optNum(email, "jargon_free_score", 1),
      pii_leaks: optNum(email, "pii_leak_count"),
    },
    escalation: {
      ticket_id: `ESC-${draftId.replace(/^DRAFT-/, "")}`,
      title: optStr(esc, "title"),
      severity: (DRAFT_SEVERITY.has(sev) ? sev : "P3") as "P1" | "P2" | "P3",
      owner: optStr(esc, "suggested_owner", "Integrations"),
      fault_code: fault,
      evidence_ids: Array.isArray(esc["evidence_ids"]) ? esc["evidence_ids"].map(String) : req.evidence_ids,
      customer_impact: req.summary ?? "",
      repro_summary: optStr(esc, "repro_summary"),
      verification_checklist: Array.isArray(esc["checklist"]) ? esc["checklist"].map(String) : [],
    },
  };
}

export const toApproveRequest = (req: CommsApproveRequest) => ({
  profile_id: req.profile,
  draft_id: req.draft_id,
  decision: req.decision === "approve" ? "approved" : "rejected",
  approver: req.approver,
  subject: req.subject,
  body: req.body,
  notes: req.note,
  evidence_ids: req.evidence_ids,
  fault_code: faultToLive(req.fault_code),
  // Only assert a verified root cause for a server-issued draft that cites evidence. The server
  // re-checks this against its own issued_drafts record and fails closed (HTTP 422) otherwise.
  verified_root_cause: Boolean(req.draft_id && req.evidence_ids?.length),
});

export function fromReceipt(raw: unknown): Receipt {
  const ep = "receipt";
  const r = need(ep, raw, "receipt");
  const seq = r["sequence"];
  if (typeof seq !== "number") throw new LiveContractError(ep, `"sequence" is not a number`);
  return {
    sequence: seq,
    profile: optStr(r, "profile_id", optStr(r, "profile")),
    action_type: optStr(r, "action_type").toUpperCase(),
    actor: optStr(r, "actor"),
    subject_ref: optStr(r, "subject_ref", optStr(r, "profile_id")),
    payload_sha256: optStr(r, "payload_digest", optStr(r, "payload_sha256")),
    prev_hash: str(ep, r, "prev_hash"),
    receipt_hash: str(ep, r, "receipt_hash"),
    created_at: optStr(r, "created_at"),
  };
}

export function fromApprove(raw: unknown): CommsApproveResult {
  const ep = "POST /api/comms/approve";
  const body = need(ep, raw);
  const decision = str(ep, body, "decision");
  return { status: decision === "approved" ? "approved" : "rejected", receipt: fromReceipt(body["receipt"]) };
}

/* ------------------------------------------------------------------ evals, receipts, reset */

const EVAL_GATES: Array<{ key: string; label: string; ci?: string; trials: "cases" | "emails" }> = [
  { key: "fault_accuracy", label: "Fault accuracy", ci: "fault_accuracy_wilson_95_ci", trials: "cases" },
  { key: "email_word_limit_compliance", label: "Email ≤ 150 words", ci: "email_word_limit_wilson_95_ci", trials: "emails" },
  { key: "jargon_free_score", label: "Jargon-free score", trials: "emails" },
  { key: "pii_leak_rate", label: "PII leak rate", ci: "pii_leak_rate_wilson_95_ci", trials: "cases" },
];
const OPS: Record<string, string> = { ">=": "≥", "<=": "≤", "==": "=", ">": ">", "<": "<" };
const SLICE_LABEL: Record<string, string> = {
  saml: "SAML fault classification",
  scim: "SCIM conflict diagnosis",
  webhook: "Webhook HMAC / HTTP root cause",
  email: "≤ 150-word plain-English email",
};

export function fromEvals(raw: unknown): EvalScorecard {
  const ep = "GET /api/evals/latest";
  const body = need(ep, raw);
  const m = need(ep, body["metrics"], "metrics");
  const cases = objs(body["cases"]);
  const total = optNum(body, "total_cases", cases.length);
  const slices = isObj(body["slices"]) ? body["slices"] : {};
  const emailSlice = isObj(slices["email"]) ? slices["email"] : {};
  // Word-limit and jargon metrics are computed over cases that produced an email.
  const emails = cases.filter((c) => isObj(c["email"])).length || optNum(emailSlice, "total", 1);
  const thresholds = new Map(objs(body["thresholds"]).map((t) => [optStr(t, "metric"), t]));
  const value = (k: string) => {
    const v = m[k];
    if (typeof v !== "number") throw new LiveContractError(ep, `metrics.${k} is not a number`);
    return v;
  };
  const metrics: EvalMetric[] = EVAL_GATES.map((g) => {
    const v = value(g.key);
    const t = thresholds.get(g.key);
    const trials = g.trials === "cases" ? total : emails;
    const ci = g.ci && Array.isArray(m[g.ci]) ? (m[g.ci] as number[]) : [v, v];
    return {
      key: g.key,
      label: g.label,
      value: v,
      threshold: t ? `${OPS[optStr(t, "operator")] ?? optStr(t, "operator")} ${optNum(t, "target").toFixed(2)}` : "No gate",
      passed: t ? t["met"] === true : true,
      successes: Math.round(v * trials),
      trials,
      ci_low: Number(ci[0] ?? v),
      ci_high: Number(ci[1] ?? v),
    };
  });
  return {
    suite: `evals/golden.jsonl (${total} cases, live FastAPI)`,
    run_id: `run-${optNum(body, "seed")}-${optStr(body, "golden_sha256").slice(0, 8) || "live"}`,
    seed: optNum(body, "seed"),
    total,
    passed: optNum(body, "passed_cases"),
    fault_accuracy: value("fault_accuracy"),
    email_word_limit_compliance: value("email_word_limit_compliance"),
    jargon_free_score: value("jargon_free_score"),
    pii_leak_rate: value("pii_leak_rate"),
    brier_skill_score: value("brier_skill_score"),
    metrics,
    slices: Object.entries(slices)
      .filter((e): e is [string, Obj] => isObj(e[1]))
      .map(([key, s]) => ({ key, label: SLICE_LABEL[key] ?? key, passed: optNum(s, "passed"), total: optNum(s, "total") })),
    gate_passed: body["all_thresholds_met"] === true,
  };
}

export function fromVerify(raw: unknown): ReceiptVerifyResult {
  const ep = "GET /api/receipts/verify";
  const body = need(ep, raw);
  if (typeof body["valid"] !== "boolean") throw new LiveContractError(ep, `"valid" is not a boolean`);
  const receipts = arr(ep, body, "receipts").map(fromReceipt);
  const total = optNum(body, "total_receipts", receipts.length);
  const brokenAt = typeof body["broken_at_sequence"] === "number" ? (body["broken_at_sequence"] as number) : null;
  return {
    valid: body["valid"],
    total,
    verified: body["valid"] ? total : Math.max(0, (brokenAt ?? 1) - 1),
    broken_at: brokenAt,
    receipts,
  };
}

export function fromReset(profile: ProfileId, raw: unknown): ResetResult {
  const ep = "POST /api/demo/reset";
  const body = need(ep, raw);
  if (body["ok"] !== true) throw new LiveContractError(ep, `"ok" is not true`);
  const counts = isObj(body["counts"]) ? body["counts"] : {};
  return { status: "reset", profile, receipts: optNum(counts, "audit_receipts") };
}
