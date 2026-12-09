// Plain-English copy for the "At a glance" strip and alert headlines. Written for a recruiter or
// hiring manager reading for 15 seconds: no acronyms in the headline copy, technical terms live in
// the subtle tags and the detail panels underneath.

import type { AlertKind, ProfileId, SamlFaultCode, ScimConflictType, WebhookFaultCode } from "./types";

export interface GlanceCopy {
  /** Role focus shown beside the heading, in plain words. */
  role: string;
  /** One sentence, zero acronyms. */
  solves: string;
  /** Three verified proof points, 6 to 10 words each. */
  proof: [string, string, string];
  /** The one obvious action and the trace it opens. */
  /** sampleId targets the standalone fixture; fault resolves the same trace when the live API names it differently. */
  action: { label: string; kind: AlertKind; sampleId: string; fault: string };
  /** One line shown after the action runs. */
  takeaway: string;
}

export const GLANCE: Record<ProfileId, GlanceCopy> = {
  "ethena-compliance-saas": {
    role: "Customer onboarding for a compliance training product",
    solves:
      "When a new customer's employees cannot sign in or never get their required training, this finds the exact cause in minutes and writes a clear fix note for their HR team.",
    proof: [
      "10+ years B2B support, 99% CSAT, 100% SLA",
      "10 active cloud and identity certifications, including Okta",
      "231 audit receipts and 11 safety gates in daily use",
    ],
    action: { label: "See Broken Login Fix", kind: "saml", sampleId: "saml-eth-cert-expired", fault: "CERT_EXPIRED" },
    takeaway:
      "An expired login key was locking out every employee. The app named it in seconds and drafted the HR note, replacing a two day ticket loop.",
  },
  "helpscout-solutions-mcp": {
    role: "Solutions engineering for a customer support platform",
    solves:
      "Before a new customer signs, this proves their support inbox connections work and points to the exact broken link in one click.",
    proof: [
      "122 live AI-assisted tickets, 47% approved without edits",
      "1,170-run AI evaluation lab with zero unhandled errors",
      "10+ years B2B support at 99% CSAT",
    ],
    action: { label: "See Rejected Message Fix", kind: "webhook", sampleId: "wh-hs-401", fault: "HMAC_SIGNATURE_MISMATCH" },
    takeaway:
      "A mismatched security key made the customer's system reject every new message. One replay proved it, so the trial stays on schedule.",
  },
  "doppler-secrets-onboarding": {
    role: "Enterprise onboarding for a security product",
    solves:
      "When a security customer rolls out to thousands of staff, this catches broken sign ins and former employees who still have access.",
    proof: [
      "10 active security certifications, including AWS Security Specialty",
      "Former AWS Cloud Support Engineer, 10+ years B2B",
      "231 immutable audit receipts, 11 deterministic safety gates",
    ],
    action: { label: "See Former Staff Access Caught", kind: "scim", sampleId: "scim-dop-orphan", fault: "ORPHANED_DEPROVISIONED_USER" },
    takeaway:
      "A departed employee still had access. The app flagged it before go live, closing a security gap without a manual audit.",
  },
  "lms-hris-onboarding": {
    role: "Implementation for a corporate learning platform",
    solves:
      "When new learners cannot sign in or show up without their courses, this finds the cause and tells the customer how to fix it in plain words.",
    proof: [
      "100% SLA across 35 to 50 weekly cases",
      "480+ Python automation scripts, 500+ logged defect fixes",
      "942-page knowledge library and 40 reusable workflow skills",
    ],
    action: { label: "See Broken Login Fix", kind: "saml", sampleId: "saml-lms-skew", fault: "CLOCK_SKEW_EXCEEDED" },
    takeaway:
      "The customer's login server clock ran almost seven minutes fast and rejected learners. The app named it and drafted the fix, so courses start on time.",
  },
};

type FaultCode = SamlFaultCode | ScimConflictType | WebhookFaultCode;

/** Plain-English headline plus a subtle technical tag for each fault code. */
export const FAULT_PLAIN: Record<FaultCode, { headline: string; tag: string }> = {
  SAML_OK: { headline: "Sign in working", tag: "SAML OK" },
  ENTITY_ID_MISMATCH: { headline: "Login app pointed at the wrong company", tag: "SAML Entity ID" },
  ACS_URL_DRIFT: { headline: "Login sending staff to the wrong address", tag: "SAML ACS URL" },
  CERT_EXPIRED: { headline: "Expired login key locking out staff", tag: "SAML cert" },
  NAMEID_MISSING: { headline: "Login not saying who the user is", tag: "SAML NameID" },
  CLOCK_SKEW_EXCEEDED: { headline: "Server clock out of sync blocks sign in", tag: "SAML clock skew" },
  SIGNATURE_INVALID: { headline: "Outdated login security setting", tag: "SAML signature" },
  SCIM_OK: { headline: "Staff list in sync", tag: "SCIM OK" },
  DUPLICATE_EXTERNAL_ID_409: { headline: "Rehired employee sync blocked", tag: "SCIM 409" },
  MISSING_DEPARTMENT: { headline: "Employee missing a department", tag: "SCIM attribute" },
  MISSING_MANAGER_ID: { headline: "Employee missing a manager", tag: "SCIM attribute" },
  ORPHANED_DEPROVISIONED_USER: { headline: "Former employee still has access", tag: "SCIM orphan" },
  GROUP_DRIFT: { headline: "Team membership out of date", tag: "SCIM groups" },
  DELIVERED_OK: { headline: "Customer alert delivered", tag: "Webhook 200" },
  HMAC_SIGNATURE_MISMATCH: { headline: "Customer system rejecting our alerts", tag: "Webhook 401" },
  OAUTH_SCOPE_MISSING: { headline: "Connector missing a permission", tag: "Webhook 403" },
  RATE_LIMITED_RETRY_BACKOFF: { headline: "Customer system asking us to slow down", tag: "Webhook 429" },
  UPSTREAM_TIMEOUT_502: { headline: "Customer alert timing out", tag: "Webhook 502" },
  GATEWAY_TIMEOUT_504: { headline: "Customer alert timing out", tag: "Webhook 504" },
  PAYLOAD_REJECTED_400: { headline: "Customer system refusing the alert format", tag: "Webhook 400" },
};

export function faultPlain(code: string): { headline: string; tag: string } | null {
  return (FAULT_PLAIN as Record<string, { headline: string; tag: string }>)[code] ?? null;
}
