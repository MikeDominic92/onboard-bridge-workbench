// OnboardBridge API contract shared by the live FastAPI client and the in-browser mock engine.
// All tenants, hosts, and mailboxes are synthetic and use RFC 2606 domains (.invalid / .example).

export const PROFILE_IDS = [
  "ethena-compliance-saas",
  "helpscout-solutions-mcp",
  "doppler-secrets-onboarding",
  "lms-hris-onboarding",
] as const;
export type ProfileId = (typeof PROFILE_IDS)[number];

export const VIEW_IDS = ["queue", "inspector", "webhooks", "comms", "architecture"] as const;
export type ViewId = (typeof VIEW_IDS)[number];

export type Theme = "light" | "dark";
export type Status = "pass" | "warn" | "block";
export type ApiMode = "live" | "standalone";

export interface HealthResponse {
  status: "ok";
  mode: string;
  version: string;
  seed: number;
}

export interface TenantSummary {
  name: string;
  domain: string;
  idp: string;
  hris: string;
  stage: string;
  health_score: number;
  open_blockers: number;
  /** null when the source (e.g. the live API) records no triage timing. */
  avg_triage_latency_s: number | null;
  receipt_count: number;
}

export interface RoiHighlight {
  label: string;
  value: string;
  detail: string;
}

export interface SamlSample {
  id: string;
  label: string;
  expected_fault: SamlFaultCode;
  xml: string;
  expected_entity_id: string;
  expected_acs_url: string;
  received_at: string;
}

export interface HrisRecord {
  employee_id: string;
  external_id: string;
  email: string;
  display_name: string;
  department: string | null;
  manager_id: string | null;
  status: "active" | "terminated";
  is_top_level?: boolean;
}

export interface ScimUser {
  id: string;
  externalId: string;
  userName: string;
  active: boolean;
  department: string | null;
  managerId: string | null;
}

export interface ScimGroup {
  id: string;
  displayName: string;
  members: string[]; // externalIds
}

export interface ScimSample {
  id: string;
  label: string;
  expected_fault: ScimConflictType;
  hris_roster: HrisRecord[];
  scim_users: ScimUser[];
  scim_groups: ScimGroup[];
  department_groups: Record<string, string>;
}

export interface WebhookSample {
  id: string;
  label: string;
  expected_fault: WebhookFaultCode;
  url: string;
  http_status: number;
  received_signature: string;
  signing_secret: string;
  oauth_scopes: string[];
  required_scopes: string[];
  payload: string;
  timestamp: string;
  latency_ms: number;
  attempts: number;
  retry_after_s: number | null;
  /** Human-readable description of the bytes the HMAC covers (defaults to the standalone scheme). */
  signing_scheme?: string;
}

export interface EvidenceDefaults {
  evidence_ids: string[];
  fault_code: string;
  source: EvidenceSource;
  summary: string;
}

export interface Profile {
  id: ProfileId;
  label: string;
  short_label: string;
  archetype: string;
  primary_workflow: string;
  tenant: TenantSummary;
  roi: RoiHighlight[];
  samples: {
    saml: SamlSample[];
    scim: ScimSample[];
    webhook: WebhookSample[];
  };
  default_evidence: EvidenceDefaults;
}

export type AlertKind = "saml" | "scim" | "webhook";

export interface AlertEvent {
  id: string;
  kind: AlertKind;
  severity: Status;
  title: string;
  detail: string;
  fault_code: string;
  sample_id: string;
  detected_at: string;
  /** null when the source (e.g. the live API) records no triage timing. */
  triage_latency_s: number | null;
}

export interface EventsResponse {
  profile: ProfileId;
  tenant: TenantSummary;
  events: AlertEvent[];
}

/* ---------- SAML ---------- */

export const SAML_FAULT_CODES = [
  "SAML_OK",
  "ENTITY_ID_MISMATCH",
  "ACS_URL_DRIFT",
  "CERT_EXPIRED",
  "NAMEID_MISSING",
  "CLOCK_SKEW_EXCEEDED",
  "SIGNATURE_INVALID",
] as const;
export type SamlFaultCode = (typeof SAML_FAULT_CODES)[number];

export type SamlCheckId = "entity_id" | "acs_url" | "cert_expiry" | "name_id" | "clock_skew" | "signature";

export interface SamlCheck {
  id: SamlCheckId;
  label: string;
  status: Status;
  expected: string;
  observed: string;
  detail: string;
}

export interface SamlInspectRequest {
  profile: ProfileId;
  xml: string;
  expected_entity_id: string;
  expected_acs_url: string;
  received_at?: string;
}

export interface SamlInspectResult {
  evidence_id: string;
  fault_code: SamlFaultCode;
  status: Status;
  confidence: number;
  checks: SamlCheck[];
  metadata: Record<string, string>;
  remediation: string[];
  pii_redactions: number;
  redacted_xml: string;
}

/* ---------- SCIM ---------- */

export const SCIM_CONFLICT_TYPES = [
  "SCIM_OK",
  "DUPLICATE_EXTERNAL_ID_409",
  "MISSING_DEPARTMENT",
  "MISSING_MANAGER_ID",
  "ORPHANED_DEPROVISIONED_USER",
  "GROUP_DRIFT",
] as const;
export type ScimConflictType = (typeof SCIM_CONFLICT_TYPES)[number];

export interface ScimConflict {
  id: string;
  type: Exclude<ScimConflictType, "SCIM_OK">;
  title: string;
  http_status: number | null;
  severity: Status;
  subject: string;
  detail: string;
  remediation: string;
}

export interface ScimReconcileRequest {
  profile: ProfileId;
  hris_roster: HrisRecord[];
  scim_users: ScimUser[];
  scim_groups: ScimGroup[];
  department_groups: Record<string, string>;
}

export interface ScimReconcileResult {
  evidence_id: string;
  fault_code: ScimConflictType;
  status: Status;
  confidence: number;
  summary: {
    hris_records: number;
    hris_active: number;
    scim_users: number;
    scim_active: number;
    scim_groups: number;
    conflicts: number;
  };
  conflicts: ScimConflict[];
}

/* ---------- Webhooks ---------- */

export const WEBHOOK_FAULT_CODES = [
  "DELIVERED_OK",
  "HMAC_SIGNATURE_MISMATCH",
  "OAUTH_SCOPE_MISSING",
  "RATE_LIMITED_RETRY_BACKOFF",
  "UPSTREAM_TIMEOUT_502",
  "GATEWAY_TIMEOUT_504",
  "PAYLOAD_REJECTED_400",
] as const;
export type WebhookFaultCode = (typeof WEBHOOK_FAULT_CODES)[number];

export interface WebhookReplayRequest {
  profile: ProfileId;
  sample_id: string;
  url: string;
  http_status: number;
  received_signature: string;
  oauth_scopes: string[];
  required_scopes: string[];
  payload: string;
  timestamp: string;
}

export interface WebhookReplayResult {
  evidence_id: string;
  fault_code: WebhookFaultCode;
  status: Status;
  confidence: number;
  http_status: number;
  classification: string;
  expected_signature: string;
  received_signature: string;
  signature_match: boolean;
  constant_time_compare: boolean;
  missing_scopes: string[];
  retry_strategy: string;
  repro_script: string;
  repro_line_count: number;
  pii_redactions: number;
}

/* ---------- Comms ---------- */

export type EvidenceSource = "saml" | "scim" | "webhook" | "preset";

export interface EvidenceContext {
  evidence_ids: string[];
  fault_code: string;
  source: EvidenceSource;
  summary: string;
}

export interface CommsDraftRequest {
  profile: ProfileId;
  evidence_ids: string[];
  fault_code: string;
  root_cause_verified: boolean;
  summary?: string;
}

export interface CustomerEmail {
  subject: string;
  body: string;
  word_count: number;
  jargon_free_score: number;
  pii_leaks: number;
}

export interface EscalationTicket {
  ticket_id: string;
  title: string;
  severity: "P1" | "P2" | "P3";
  owner: string;
  fault_code: string;
  evidence_ids: string[];
  customer_impact: string;
  repro_summary: string;
  verification_checklist: string[];
}

export interface CommsDraftResult {
  draft_id: string;
  email: CustomerEmail;
  escalation: EscalationTicket;
}

export interface CommsApproveRequest {
  profile: ProfileId;
  draft_id: string;
  decision: "approve" | "reject";
  approver: string;
  note: string;
  subject: string;
  body: string;
  /** Evidence cited by the draft; the live API re-checks the policy gate against these. */
  evidence_ids: string[];
  fault_code: string;
}

export interface Receipt {
  sequence: number;
  profile: string;
  action_type: string;
  actor: string;
  subject_ref: string;
  payload_sha256: string;
  prev_hash: string;
  receipt_hash: string;
  created_at: string;
}

export interface CommsApproveResult {
  status: "approved" | "rejected";
  receipt: Receipt;
}

export interface ReceiptVerifyResult {
  valid: boolean;
  total: number;
  verified: number;
  broken_at: number | null;
  receipts: Receipt[];
}

export interface ResetResult {
  status: "reset";
  profile: ProfileId;
  receipts: number;
}

/* ---------- Evals ---------- */

export interface EvalMetric {
  key: string;
  label: string;
  value: number;
  threshold: string;
  passed: boolean;
  successes: number;
  trials: number;
  ci_low: number;
  ci_high: number;
}

export interface EvalSlice {
  key: string;
  label: string;
  passed: number;
  total: number;
}

export interface EvalScorecard {
  suite: string;
  run_id: string;
  seed: number;
  total: number;
  passed: number;
  fault_accuracy: number;
  email_word_limit_compliance: number;
  jargon_free_score: number;
  pii_leak_rate: number;
  brier_skill_score: number;
  metrics: EvalMetric[];
  slices: EvalSlice[];
  gate_passed: boolean;
}

/** Thrown for guardrail/policy rejections (HTTP 4xx with structured detail). */
export class ApiPolicyError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiPolicyError";
    this.status = status;
    this.code = code;
  }
}
