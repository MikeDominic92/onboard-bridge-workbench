// Deterministic synthetic fixtures (seed=20261207). RFC 2606 domains only: *.invalid and *.example.
// Every person, tenant, mailbox, and host below is fictional.

import { DEMO_NOW, type SamlFixtureSpec } from "./saml";
import type {
  AlertKind,
  EvidenceDefaults,
  HrisRecord,
  ProfileId,
  RoiHighlight,
  SamlFaultCode,
  ScimConflictType,
  ScimGroup,
  ScimUser,
  Status,
  WebhookFaultCode,
} from "./types";

export const SEED = 20261207;

export interface AlertSpec {
  severity: Status;
  title: string;
  detail: string;
  triage_latency_s: number;
  detected_at: string;
}

export interface SamlSampleSeed {
  id: string;
  label: string;
  fault: SamlFaultCode;
  mutate: Partial<SamlFixtureSpec>;
  alert: AlertSpec;
}

export interface ScimSampleSeed {
  id: string;
  label: string;
  fault: ScimConflictType;
  alert: AlertSpec;
}

export interface WebhookSampleSeed {
  id: string;
  label: string;
  fault: WebhookFaultCode;
  path: string;
  http_status: number;
  signature_mode: "valid" | "rotated-secret";
  oauth_scopes: string[];
  required_scopes: string[];
  payload: Record<string, unknown>;
  at: string;
  latency_ms: number;
  attempts: number;
  retry_after_s: number | null;
  alert: AlertSpec;
}

export interface ProfileSeed {
  id: ProfileId;
  label: string;
  short_label: string;
  archetype: string;
  primary_workflow: string;
  tenant: {
    name: string;
    domain: string;
    idp: string;
    hris: string;
    stage: string;
    health_score: number;
  };
  org: string;
  ext_prefix: string;
  sp_host: string;
  tenant_slug: string;
  idp_entity: string;
  roi: RoiHighlight[];
  saml: SamlSampleSeed[];
  scim: ScimSampleSeed[];
  webhooks: WebhookSampleSeed[];
  default_evidence: EvidenceDefaults;
}

const at = (hhmmss: string) => `2026-12-07T${hhmmss}Z`;

export const PROFILE_SEEDS: ProfileSeed[] = [
  {
    id: "ethena-compliance-saas",
    label: "Compliance Training SaaS · Okta",
    short_label: "Compliance Training",
    archetype: "Compliance Training SaaS",
    primary_workflow: "Expired Okta X.509 SAML cert · Workday SCIM 409 · failing assignment webhook",
    tenant: {
      name: "Larkspur Health Partners",
      domain: "larkspur-health.invalid",
      idp: "Okta",
      hris: "Workday",
      stage: "SSO Go-Live · Week 3 of 6",
      health_score: 62,
    },
    org: "Larkspur Health Partners",
    ext_prefix: "WD-1002",
    sp_host: "training-app.example",
    tenant_slug: "larkspur",
    idp_entity: "https://okta.larkspur-health.invalid/app/exk20261207/sso/saml",
    roi: [
      { label: "SSO triage time", value: "42 → 6 min", detail: "Expired cert isolated straight from raw XML" },
      { label: "HR email length", value: "≤ 150 words", detail: "Plain-English, legal-safe, zero jargon" },
      { label: "Roster blockers", value: "409 pre-sync", detail: "Duplicate Workday IDs caught before assignment day" },
    ],
    saml: [
      {
        id: "saml-eth-cert-expired",
        label: "Okta assertion · expired X.509 signing cert",
        fault: "CERT_EXPIRED",
        mutate: { certNotBefore: "2024-11-30T00:00:00Z", certNotAfter: "2026-11-30T23:59:59Z" },
        alert: {
          severity: "block",
          title: "All Okta sign-ins failing since Dec 1",
          detail: "SP rejects every assertion: X.509 signing cert NotAfter 2026-11-30.",
          triage_latency_s: 372,
          detected_at: at("08:14:09"),
        },
      },
      {
        id: "saml-eth-valid",
        label: "Okta assertion · healthy baseline",
        fault: "SAML_OK",
        mutate: {},
        alert: {
          severity: "pass",
          title: "Pilot cohort sign-in verified",
          detail: "Baseline assertion passes all six checks.",
          triage_latency_s: 41,
          detected_at: at("07:02:51"),
        },
      },
      {
        id: "saml-eth-entity",
        label: "Re-created Okta app · Entity ID mismatch",
        fault: "ENTITY_ID_MISMATCH",
        mutate: { issuer: "https://okta.larkspur-health.invalid/app/exk20261130/sso/saml" },
        alert: {
          severity: "warn",
          title: "Sandbox app issuer drift",
          detail: "Issuer points at a re-created Okta app; sandbox only.",
          triage_latency_s: 228,
          detected_at: at("10:31:44"),
        },
      },
    ],
    scim: [
      {
        id: "scim-eth-409",
        label: "Workday sync · 409 duplicate external ID (rehire)",
        fault: "DUPLICATE_EXTERNAL_ID_409",
        alert: {
          severity: "block",
          title: "Workday → SCIM POST /Users returned 409",
          detail: "Rehired employee's Workday ID is still bound to a legacy account.",
          triage_latency_s: 515,
          detected_at: at("09:05:17"),
        },
      },
      {
        id: "scim-eth-dept",
        label: "Workday sync · missing department",
        fault: "MISSING_DEPARTMENT",
        alert: {
          severity: "warn",
          title: "1 learner has no department",
          detail: "Curriculum cannot be assigned until department is set.",
          triage_latency_s: 190,
          detected_at: at("11:48:02"),
        },
      },
    ],
    webhooks: [
      {
        id: "wh-eth-502",
        label: "assignment.created · 502 upstream timeout",
        fault: "UPSTREAM_TIMEOUT_502",
        path: "/v1/training/assignments",
        http_status: 502,
        signature_mode: "valid",
        oauth_scopes: ["assignments.write"],
        required_scopes: ["assignments.write"],
        payload: {
          event: "assignment.created",
          tenant: "larkspur-health.invalid",
          assignment_id: "asg_20261207_0042",
          learner: { external_id: "WD-100206", email: "drew.holloway@larkspur-health.invalid" },
          course: "Workplace Harassment Prevention 2026",
          due_at: "2027-01-15T00:00:00Z",
        },
        at: "2026-12-07T13:42:10Z",
        latency_ms: 30014,
        attempts: 3,
        retry_after_s: null,
        alert: {
          severity: "warn",
          title: "Assignment webhook failing with 502",
          detail: "3 attempts timed out at 30 s behind the customer proxy.",
          triage_latency_s: 448,
          detected_at: at("13:43:02"),
        },
      },
      {
        id: "wh-eth-ok",
        label: "assignment.completed · delivered",
        fault: "DELIVERED_OK",
        path: "/v1/training/completions",
        http_status: 200,
        signature_mode: "valid",
        oauth_scopes: ["assignments.write"],
        required_scopes: ["assignments.write"],
        payload: {
          event: "assignment.completed",
          tenant: "larkspur-health.invalid",
          assignment_id: "asg_20261207_0017",
          learner: { external_id: "WD-100202" },
          completed_at: "2026-12-07T12:10:33Z",
        },
        at: "2026-12-07T12:10:35Z",
        latency_ms: 212,
        attempts: 1,
        retry_after_s: null,
        alert: {
          severity: "pass",
          title: "Completion webhook healthy",
          detail: "Signed, verified, and acknowledged in 212 ms.",
          triage_latency_s: 12,
          detected_at: at("12:10:36"),
        },
      },
    ],
    default_evidence: {
      evidence_ids: ["EV-SAML-ETH-0001", "EV-SCIM-ETH-0409"],
      fault_code: "CERT_EXPIRED",
      source: "preset",
      summary: "Expired Okta X.509 signing certificate (NotAfter 2026-11-30) is blocking every employee sign-in.",
    },
  },
  {
    id: "helpscout-solutions-mcp",
    label: "Support SaaS & MCP · Workspace",
    short_label: "Support SaaS",
    archetype: "Customer Support SaaS & MCP",
    primary_workflow: "Webhook HMAC mismatch · MCP inbox OAuth scope error · POC discovery trace",
    tenant: {
      name: "Brightwater Outfitters",
      domain: "brightwater-outfitters.invalid",
      idp: "Google Workspace",
      hris: "BambooHR",
      stage: "POC Discovery · Day 9 of 14",
      health_score: 71,
    },
    org: "Brightwater Outfitters",
    ext_prefix: "BHR-40",
    sp_host: "support-app.example",
    tenant_slug: "brightwater",
    idp_entity: "https://accounts.brightwater-outfitters.invalid/o/saml2?idpid=C0bw2026",
    roi: [
      { label: "POC environment", value: "< 1 s switch", detail: "Tailored demo tenant with zero code forks" },
      { label: "Webhook root cause", value: "1 replay", detail: "HMAC mismatch proven by constant-time compare" },
      { label: "MCP connector fix", value: "1 re-consent", detail: "Missing OAuth scope named exactly" },
    ],
    saml: [
      {
        id: "saml-hs-nameid",
        label: "Workspace assertion · NameID missing",
        fault: "NAMEID_MISSING",
        mutate: { nameId: null },
        alert: {
          severity: "block",
          title: "Agents bounced at sign-in",
          detail: "Assertion arrives with no NameID for the POC agent group.",
          triage_latency_s: 296,
          detected_at: at("09:22:40"),
        },
      },
      {
        id: "saml-hs-sha1",
        label: "Legacy app · SHA-1 signature",
        fault: "SIGNATURE_INVALID",
        mutate: { sha1Signature: true },
        alert: {
          severity: "warn",
          title: "Legacy SSO app signs with SHA-1",
          detail: "Policy rejects rsa-sha1 signatures.",
          triage_latency_s: 205,
          detected_at: at("10:02:13"),
        },
      },
      {
        id: "saml-hs-valid",
        label: "Workspace assertion · healthy baseline",
        fault: "SAML_OK",
        mutate: {},
        alert: {
          severity: "pass",
          title: "Admin sign-in verified",
          detail: "Baseline assertion passes all six checks.",
          triage_latency_s: 38,
          detected_at: at("07:45:20"),
        },
      },
    ],
    scim: [
      {
        id: "scim-hs-drift",
        label: "BambooHR → groups · drift",
        fault: "GROUP_DRIFT",
        alert: {
          severity: "warn",
          title: "Agent group out of sync",
          detail: "One engineer missing, one compliance user misfiled.",
          triage_latency_s: 244,
          detected_at: at("11:15:09"),
        },
      },
      {
        id: "scim-hs-ok",
        label: "BambooHR → SCIM · clean",
        fault: "SCIM_OK",
        alert: {
          severity: "pass",
          title: "Roster in sync",
          detail: "8 HRIS records match SCIM users and groups.",
          triage_latency_s: 22,
          detected_at: at("08:00:00"),
        },
      },
    ],
    webhooks: [
      {
        id: "wh-hs-401",
        label: "conversation.created · 401 HMAC mismatch",
        fault: "HMAC_SIGNATURE_MISMATCH",
        path: "/hooks/inbox/conversations",
        http_status: 401,
        signature_mode: "rotated-secret",
        oauth_scopes: ["mailbox.read", "conversations.read"],
        required_scopes: ["mailbox.read", "conversations.read"],
        payload: {
          event: "conversation.created",
          mailbox: "support@brightwater-outfitters.invalid",
          conversation_id: 48213,
          customer: { email: "casey.brooks@brightwater-outfitters.invalid", phone: "+1 555 010 0142" },
          subject: "Order status question",
          created_at: "2026-12-07T14:40:12Z",
        },
        at: "2026-12-07T14:40:13Z",
        latency_ms: 88,
        attempts: 4,
        retry_after_s: null,
        alert: {
          severity: "block",
          title: "Inbox webhook rejected · 401",
          detail: "Receiver computes a different HMAC after secret rotation.",
          triage_latency_s: 331,
          detected_at: at("14:41:00"),
        },
      },
      {
        id: "wh-hs-403",
        label: "MCP inbox connector · 403 OAuth scope",
        fault: "OAUTH_SCOPE_MISSING",
        path: "/mcp/inbox/tools/conversations.search",
        http_status: 403,
        signature_mode: "valid",
        oauth_scopes: ["mailbox.read"],
        required_scopes: ["mailbox.read", "conversations.read"],
        payload: {
          event: "mcp.tool_call",
          connector: "inbox-mcp",
          tool: "conversations.search",
          query: "status:active tag:poc",
          requested_by: "riley.morgan@brightwater-outfitters.invalid",
        },
        at: "2026-12-07T14:05:51Z",
        latency_ms: 64,
        attempts: 1,
        retry_after_s: null,
        alert: {
          severity: "block",
          title: "MCP inbox connector · 403",
          detail: "Token lacks conversations.read scope.",
          triage_latency_s: 187,
          detected_at: at("14:06:20"),
        },
      },
    ],
    default_evidence: {
      evidence_ids: ["EV-WH-HS-0401"],
      fault_code: "HMAC_SIGNATURE_MISMATCH",
      source: "preset",
      summary: "Inbox webhook rejected with 401 because the receiver still verifies with the pre-rotation signing secret.",
    },
  },
  {
    id: "doppler-secrets-onboarding",
    label: "Secrets Management SaaS · Entra",
    short_label: "Secrets Management",
    archetype: "Secrets Management SaaS",
    primary_workflow: "Entra ID ACS URL drift · SCIM deprovisioning orphan · webhook 429 backoff",
    tenant: {
      name: "Cobalt Ridge Fintech",
      domain: "cobaltridge.invalid",
      idp: "Microsoft Entra ID",
      hris: "Rippling",
      stage: "Security Review · SSO Cutover",
      health_score: 58,
    },
    org: "Cobalt Ridge Fintech",
    ext_prefix: "RPL-77",
    sp_host: "secrets-app.example",
    tenant_slug: "cobaltridge",
    idp_entity: "https://sts.cobaltridge.invalid/f3c1e2a0-2026-4d07-9b12-000000000777/",
    roi: [
      { label: "Deprovisioning hygiene", value: "0 orphans", detail: "Terminated users caught while still active" },
      { label: "SSO cutover risk", value: "ACS drift caught", detail: "Entra reply URL mismatch flagged pre-cutover" },
      { label: "Async written triage", value: "20-line repro", detail: "Engineering gets a runnable script" },
    ],
    saml: [
      {
        id: "saml-dop-acs",
        label: "Entra ID assertion · ACS URL drift",
        fault: "ACS_URL_DRIFT",
        mutate: { destinationOverride: "https://secrets-app.example/saml/acs/cobaltridge-staging" },
        alert: {
          severity: "block",
          title: "Entra posts to staging ACS",
          detail: "Reply URL still points at the staging environment.",
          triage_latency_s: 402,
          detected_at: at("09:48:31"),
        },
      },
      {
        id: "saml-dop-expiring",
        label: "Entra ID assertion · cert expiring in 21 days",
        fault: "SAML_OK",
        mutate: { certNotBefore: "2025-12-28T00:00:00Z", certNotAfter: "2026-12-28T23:59:59Z" },
        alert: {
          severity: "warn",
          title: "Signing cert expires Dec 28",
          detail: "Valid today; rotation needed within 21 days.",
          triage_latency_s: 96,
          detected_at: at("08:30:00"),
        },
      },
      {
        id: "saml-dop-valid",
        label: "Entra ID assertion · healthy baseline",
        fault: "SAML_OK",
        mutate: {},
        alert: {
          severity: "pass",
          title: "Break-glass admin sign-in verified",
          detail: "Baseline assertion passes all six checks.",
          triage_latency_s: 35,
          detected_at: at("07:12:44"),
        },
      },
    ],
    scim: [
      {
        id: "scim-dop-orphan",
        label: "Rippling → SCIM · orphaned deprovisioned user",
        fault: "ORPHANED_DEPROVISIONED_USER",
        alert: {
          severity: "block",
          title: "Terminated user still active",
          detail: "Offboarded in Rippling, still active with group access.",
          triage_latency_s: 288,
          detected_at: at("10:20:05"),
        },
      },
      {
        id: "scim-dop-drift",
        label: "Rippling → groups · drift",
        fault: "GROUP_DRIFT",
        alert: {
          severity: "warn",
          title: "Engineering group drift",
          detail: "Group push rule skipped one engineer.",
          triage_latency_s: 173,
          detected_at: at("12:02:48"),
        },
      },
    ],
    webhooks: [
      {
        id: "wh-dop-429",
        label: "secrets.sync · 429 retry backoff",
        fault: "RATE_LIMITED_RETRY_BACKOFF",
        path: "/v2/hooks/secrets-sync",
        http_status: 429,
        signature_mode: "valid",
        oauth_scopes: ["webhooks.write"],
        required_scopes: ["webhooks.write"],
        payload: {
          event: "secrets.sync",
          project: "payments-api",
          config: "prd",
          changed_keys: 3,
          triggered_by: "taylor.reed@cobaltridge.invalid",
        },
        at: "2026-12-07T14:18:02Z",
        latency_ms: 41,
        attempts: 5,
        retry_after_s: 12,
        alert: {
          severity: "warn",
          title: "Sync webhook throttled · 429",
          detail: "Burst of 40 deliveries; Retry-After 12 s ignored.",
          triage_latency_s: 214,
          detected_at: at("14:18:40"),
        },
      },
      {
        id: "wh-dop-ok",
        label: "secrets.rotated · delivered",
        fault: "DELIVERED_OK",
        path: "/v2/hooks/secrets-rotated",
        http_status: 202,
        signature_mode: "valid",
        oauth_scopes: ["webhooks.write"],
        required_scopes: ["webhooks.write"],
        payload: { event: "secrets.rotated", project: "payments-api", config: "stg", rotated_keys: 1 },
        at: "2026-12-07T11:01:12Z",
        latency_ms: 156,
        attempts: 1,
        retry_after_s: null,
        alert: {
          severity: "pass",
          title: "Rotation webhook healthy",
          detail: "Signed, verified, and acknowledged in 156 ms.",
          triage_latency_s: 15,
          detected_at: at("11:01:13"),
        },
      },
    ],
    default_evidence: {
      evidence_ids: ["EV-SAML-DOP-0001", "EV-SCIM-DOP-0002"],
      fault_code: "ACS_URL_DRIFT",
      source: "preset",
      summary: "Entra ID sends sign-ins to the staging ACS URL instead of production.",
    },
  },
  {
    id: "lms-hris-onboarding",
    label: "B2B Learning Platform · OneLogin",
    short_label: "B2B Learning",
    archetype: "B2B Learning Platform",
    primary_workflow: "Missing manager ID in HRIS roster · SAML clock skew > 300s · delayed LMS completion webhook",
    tenant: {
      name: "Maple Grove Learning Collective",
      domain: "maplegrove-learning.invalid",
      idp: "OneLogin",
      hris: "UKG Pro (CSV + API)",
      stage: "Roster Sync Pilot · Cohort 2",
      health_score: 67,
    },
    org: "Maple Grove Learning Collective",
    ext_prefix: "UKG-3001",
    sp_host: "learning-app.example",
    tenant_slug: "maplegrove",
    idp_entity: "https://maplegrove-learning.invalid/onelogin/saml/metadata/702611",
    roi: [
      { label: "Roster completeness", value: "100% managers", detail: "Missing manager IDs flagged before routing" },
      { label: "Sign-in failures", value: "Skew ≤ 300 s", detail: "Clock drift named in plain English" },
      { label: "Completion callbacks", value: "504 → async ack", detail: "LMS delay replayed with a backoff plan" },
    ],
    saml: [
      {
        id: "saml-lms-skew",
        label: "OneLogin assertion · clock skew +412 s",
        fault: "CLOCK_SKEW_EXCEEDED",
        mutate: { issueOffsetS: 412 },
        alert: {
          severity: "block",
          title: "Intermittent sign-in rejections",
          detail: "IdP clock runs 412 s ahead of the SP.",
          triage_latency_s: 357,
          detected_at: at("08:51:26"),
        },
      },
      {
        id: "saml-lms-valid",
        label: "OneLogin assertion · healthy baseline",
        fault: "SAML_OK",
        mutate: {},
        alert: {
          severity: "pass",
          title: "Cohort 1 sign-in verified",
          detail: "Baseline assertion passes all six checks.",
          triage_latency_s: 33,
          detected_at: at("07:20:00"),
        },
      },
      {
        id: "saml-lms-entity",
        label: "OneLogin assertion · Entity ID mismatch",
        fault: "ENTITY_ID_MISMATCH",
        mutate: { issuer: "https://maplegrove-learning.invalid/onelogin/saml/metadata/702612" },
        alert: {
          severity: "warn",
          title: "Second OneLogin connector detected",
          detail: "Issuer belongs to a duplicate connector.",
          triage_latency_s: 199,
          detected_at: at("10:44:10"),
        },
      },
    ],
    scim: [
      {
        id: "scim-lms-manager",
        label: "UKG roster · missing manager ID",
        fault: "MISSING_MANAGER_ID",
        alert: {
          severity: "block",
          title: "Manager approvals cannot route",
          detail: "Cohort 2 learner exported without manager_id.",
          triage_latency_s: 264,
          detected_at: at("09:33:58"),
        },
      },
      {
        id: "scim-lms-dept",
        label: "UKG roster · missing department",
        fault: "MISSING_DEPARTMENT",
        alert: {
          severity: "warn",
          title: "1 learner has no department",
          detail: "CSV column blank for one record.",
          triage_latency_s: 141,
          detected_at: at("11:05:31"),
        },
      },
    ],
    webhooks: [
      {
        id: "wh-lms-504",
        label: "course.completed · 504 LMS delay",
        fault: "GATEWAY_TIMEOUT_504",
        path: "/lms/callbacks/completions",
        http_status: 504,
        signature_mode: "valid",
        oauth_scopes: ["completions.write"],
        required_scopes: ["completions.write"],
        payload: {
          event: "course.completed",
          learner_external_id: "UKG-300104",
          course_id: "crs-onboarding-101",
          score: 92,
          completed_at: "2026-12-07T13:58:44Z",
        },
        at: "2026-12-07T13:58:45Z",
        latency_ms: 60002,
        attempts: 2,
        retry_after_s: null,
        alert: {
          severity: "warn",
          title: "Completion callback timing out · 504",
          detail: "LMS gateway deadline hit at 60 s.",
          triage_latency_s: 318,
          detected_at: at("14:00:10"),
        },
      },
      {
        id: "wh-lms-400",
        label: "course.completed · 400 payload rejected",
        fault: "PAYLOAD_REJECTED_400",
        path: "/lms/callbacks/completions",
        http_status: 400,
        signature_mode: "valid",
        oauth_scopes: ["completions.write"],
        required_scopes: ["completions.write"],
        payload: {
          event: "course.completed",
          learner_external_id: null,
          course_id: "crs-onboarding-101",
          score: 88,
          completed_at: "2026-12-07T12:31:09Z",
        },
        at: "2026-12-07T12:31:10Z",
        latency_ms: 74,
        attempts: 1,
        retry_after_s: null,
        alert: {
          severity: "warn",
          title: "Completion rejected · 400",
          detail: "learner_external_id is null for one record.",
          triage_latency_s: 122,
          detected_at: at("12:31:40"),
        },
      },
    ],
    default_evidence: {
      evidence_ids: ["EV-SCIM-LMS-0001", "EV-SAML-LMS-0002"],
      fault_code: "MISSING_MANAGER_ID",
      source: "preset",
      summary: "A Cohort 2 learner was exported from the HRIS without a manager ID, so approvals cannot route.",
    },
  },
];

export function getSeed(id: string): ProfileSeed {
  return PROFILE_SEEDS.find((p) => p.id === id) ?? (PROFILE_SEEDS[0] as ProfileSeed);
}

/**
 * Deterministic average triage latency (whole seconds) across every seeded alert of a preset.
 * Shared by the standalone engine and the live adapter so both modes show the same number.
 */
export function seededTriageLatencyS(id: string): number {
  const seed = getSeed(id);
  const all = [...seed.saml, ...seed.scim, ...seed.webhooks].map((s) => s.alert.triage_latency_s);
  return Math.round(all.reduce((a, b) => a + b, 0) / Math.max(all.length, 1));
}

/* ---------------- SAML ---------------- */

export function samlBaseSpec(p: ProfileSeed, seedOffset = 0): SamlFixtureSpec {
  return {
    seed: SEED + seedOffset,
    issuer: p.idp_entity,
    acsUrl: `https://${p.sp_host}/saml/acs/${p.tenant_slug}`,
    audience: `https://${p.sp_host}/saml/metadata/${p.tenant_slug}`,
    nameId: `jordan.ellis@${p.tenant.domain}`,
    department: "Compliance",
    org: p.org,
    certNotBefore: "2025-06-01T00:00:00Z",
    certNotAfter: "2028-06-01T23:59:59Z",
    issueOffsetS: -2,
    receivedAt: DEMO_NOW,
  };
}

/* ---------------- SCIM ---------------- */

const PEOPLE: Array<[string, string, string | null, boolean?]> = [
  ["Avery Quinn", "People Ops", null, true],
  ["Jordan Ellis", "Compliance", "01"],
  ["Riley Morgan", "Engineering", "01"],
  ["Casey Brooks", "Engineering", "03"],
  ["Taylor Reed", "Sales", "01"],
  ["Drew Holloway", "Compliance", "02"],
  ["Parker Lane", "Sales", "05"],
  ["Skyler Vance", "Engineering", "03"],
];

export const DEPARTMENT_GROUPS: Record<string, string> = {
  "People Ops": "grp-people-ops",
  Compliance: "grp-compliance-learners",
  Engineering: "grp-engineering",
  Sales: "grp-sales",
};

export interface ScimData {
  hris_roster: HrisRecord[];
  scim_users: ScimUser[];
  scim_groups: ScimGroup[];
  department_groups: Record<string, string>;
}

export function scimBase(p: ProfileSeed): ScimData {
  const ext = (i: string) => `${p.ext_prefix}${i}`;
  const hris: HrisRecord[] = PEOPLE.map(([name, dept, mgr, top], idx) => {
    const n = String(idx + 1).padStart(2, "0");
    return {
      employee_id: `E-${n}`,
      external_id: ext(n),
      email: `${name.toLowerCase().replace(" ", ".")}@${p.tenant.domain}`,
      display_name: name,
      department: dept,
      manager_id: mgr ? `E-${mgr}` : null,
      status: "active",
      ...(top ? { is_top_level: true } : {}),
    };
  });
  const users: ScimUser[] = hris.map((h, idx) => ({
    id: `u-${String(idx + 1).padStart(3, "0")}`,
    externalId: h.external_id,
    userName: h.email,
    active: true,
    department: h.department,
    managerId: h.manager_id,
  }));
  const groups: ScimGroup[] = Object.entries(DEPARTMENT_GROUPS).map(([dept, g], idx) => ({
    id: `g-${idx + 1}`,
    displayName: g,
    members: hris.filter((h) => h.department === dept).map((h) => h.external_id),
  }));
  return { hris_roster: hris, scim_users: users, scim_groups: groups, department_groups: { ...DEPARTMENT_GROUPS } };
}

export function scimWithFault(p: ProfileSeed, fault: ScimConflictType, variant = 0): ScimData {
  const d = scimBase(p);
  const pick = <T,>(arr: T[], i: number) => arr[i % arr.length] as T;
  switch (fault) {
    case "DUPLICATE_EXTERNAL_ID_409": {
      const target = pick(d.hris_roster, 5 + variant);
      const [local, domain] = target.email.split("@");
      d.scim_users.push({
        id: "u-legacy-01",
        externalId: target.external_id,
        userName: `${(local ?? "user").replace(".", "")}.legacy@${domain}`,
        active: false,
        department: target.department,
        managerId: null,
      });
      break;
    }
    case "MISSING_DEPARTMENT":
      pick(d.hris_roster, 6 - variant).department = null;
      break;
    case "MISSING_MANAGER_ID":
      pick(d.hris_roster, 3 + variant).manager_id = null;
      break;
    case "ORPHANED_DEPROVISIONED_USER":
      pick(d.hris_roster, 4 + variant).status = "terminated";
      break;
    case "GROUP_DRIFT": {
      const eng = d.scim_groups.find((g) => g.displayName === "grp-engineering");
      const target = pick(d.hris_roster, 7 - variant);
      if (eng) {
        eng.members = eng.members.filter((m) => m !== target.external_id);
        eng.members.push(pick(d.hris_roster, 1).external_id);
      }
      break;
    }
    case "SCIM_OK":
      break;
  }
  return d;
}

/* ---------------- Webhooks ---------------- */

export function signingSecretFor(p: ProfileSeed): string {
  return `demo-signing-key-${p.tenant_slug}-0001`;
}

export function rotatedSecretFor(p: ProfileSeed): string {
  return `demo-signing-key-${p.tenant_slug}-0000-pre-rotation`;
}

export function webhookUrl(p: ProfileSeed, path: string): string {
  return `https://hooks.${p.tenant.domain}${path}`;
}

export function epochSeconds(iso: string): string {
  return String(Math.floor(Date.parse(iso) / 1000));
}

export function alertKindLabel(kind: AlertKind): string {
  return kind === "saml" ? "SAML" : kind === "scim" ? "SCIM" : "Webhook";
}
