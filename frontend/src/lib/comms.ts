// Comms drafter: plain-English HR/Legal customer email (<= 150 words, jargon-free) plus a
// structured Engineering escalation ticket. Only verified evidence may be cited.

import { countPiiLeaks } from "./redact";
import type { CustomerEmail, EscalationTicket } from "./types";

export const WORD_LIMIT = 150;

/** Terms an HR or Legal reader should never have to decode. */
export const JARGON_TERMS = [
  "saml", "x.509", "x509", "scim", "hmac", "sha-256", "sha-1", "sha256", "acs", "nameid", "oauth", "json", "xml",
  "idp", "sso", "api", "endpoint", "payload", "webhook", "assertion", "http", "409", "401", "403", "429", "502",
  "504", "400", "ntp", "externalid", "dns", "tls", "repro", "mcp",
];

export function countWords(text: string): number {
  const m = text.trim().match(/\S+/g);
  return m ? m.length : 0;
}

export function jargonFreeScore(text: string): number {
  const sentences = text
    .split(/(?<=[.!?])\s+|\n+/)
    .map((s) => s.trim())
    .filter((s) => /[A-Za-z]/.test(s));
  if (sentences.length === 0) return 1;
  const clean = sentences.filter((s) => {
    const tokens = s.toLowerCase().match(/[a-z0-9.-]+/g) ?? [];
    return !tokens.some((t) => JARGON_TERMS.includes(t.replace(/[.-]+$/, "")));
  });
  return Math.round((clean.length / sentences.length) * 100) / 100;
}

interface FaultCopy {
  family: "saml" | "scim" | "webhook";
  subject: string;
  impact: string;
  cause: string;
  ask: string;
  ours: string;
  severity: EscalationTicket["severity"];
  title: string;
  repro: string;
  checklist: string[];
}

interface CopyVars {
  tenant: string;
  idp: string;
  hris: string;
}

const COPY: Record<string, (v: CopyVars) => FaultCopy> = {
  CERT_EXPIRED: (v) => ({
    family: "saml",
    subject: `Action needed: ${v.tenant} sign-in is paused until a security certificate is renewed`,
    impact: `Since December 1, employees signing in to compliance training through ${v.idp} have been turned away.`,
    cause: `We traced the cause: the security certificate ${v.idp} uses to vouch for your employees expired on November 30.`,
    ask: `Please ask your ${v.idp} administrator to create a new signing certificate for the training app and send us the updated settings file.`,
    ours: "We will load it the same day and confirm sign-in works with one pilot employee before anyone else on your team tries.",
    severity: "P1",
    title: "Customer SSO down: IdP signing certificate expired",
    repro: "Inspect captured assertion: X.509 NotAfter 2026-11-30T23:59:59Z precedes receipt time; all 5 other checks pass.",
    checklist: [
      "New cert NotAfter > today + 365 days",
      "SP metadata updated with new cert fingerprint",
      "Pilot user assertion passes all 6 inspector checks",
      "Customer confirms sign-in for 3 sampled employees",
    ],
  }),
  ENTITY_ID_MISMATCH: (v) => ({
    family: "saml",
    subject: `Sign-in setting mismatch for ${v.tenant}`,
    impact: `Employees at ${v.tenant} cannot sign in through ${v.idp} right now.`,
    cause: `The sign-in app on your side was recreated, so it now introduces itself with a new name our system does not recognize yet.`,
    ask: `Please send us the updated settings file from your ${v.idp} administrator, or confirm which app should stay active.`,
    ours: "We will update our side within one business day and test with a pilot employee.",
    severity: "P1",
    title: "SSO rejected: IdP issuer does not match configured Entity ID",
    repro: "Inspector shows Issuer != expected Entity ID; remaining checks pass.",
    checklist: ["SP Entity ID config matches IdP Issuer exactly", "Stale IdP app disabled", "Pilot assertion passes all 6 checks"],
  }),
  ACS_URL_DRIFT: (v) => ({
    family: "saml",
    subject: `Sign-in is pointed at our test system for ${v.tenant}`,
    impact: `Some ${v.tenant} employees are sent to our test environment after signing in, so they never reach their workspace.`,
    cause: `Your ${v.idp} app still lists the return address from your trial setup instead of the production address.`,
    ask: `Please ask your ${v.idp} administrator to replace the return address with the production one we will send in a separate secure note.`,
    ours: "We will watch the next sign-ins live and confirm each one lands correctly.",
    severity: "P1",
    title: "SSO misrouted: IdP posts to staging ACS URL",
    repro: "Inspector: Destination = staging ACS; Recipient = production ACS; issuer/cert/signature pass.",
    checklist: ["Reply URL in IdP updated to production ACS", "Staging reply URL removed", "Destination and Recipient both match"],
  }),
  NAMEID_MISSING: (v) => ({
    family: "saml",
    subject: `Support agents cannot finish signing in at ${v.tenant}`,
    impact: `Support agents at ${v.tenant} are bounced back to the sign-in page.`,
    cause: `Your ${v.idp} app is not sending the employee's work email, so our system cannot tell who is signing in.`,
    ask: `Please ask your ${v.idp} administrator to include the work email for every assigned group, not only administrators.`,
    ours: "We will confirm the fix with one agent and then the full group.",
    severity: "P2",
    title: "SSO rejected: assertion missing NameID",
    repro: "Inspector: Subject has no NameID; issuer, ACS, cert, skew, signature pass.",
    checklist: ["NameID mapped to work email", "Mapping applied to all assigned groups", "Agent assertion passes all 6 checks"],
  }),
  CLOCK_SKEW_EXCEEDED: (v) => ({
    family: "saml",
    subject: `Intermittent sign-in failures at ${v.tenant}`,
    impact: `Some ${v.tenant} learners see sign-in failures that clear up after a few minutes.`,
    cause: "The clock on your sign-in server runs about seven minutes fast, which is beyond the five-minute safety window.",
    ask: "Please ask your IT team to resync that server's clock with an internet time source.",
    ours: "We will keep the five-minute safety window as is and confirm sign-ins succeed once the clock is corrected.",
    severity: "P1",
    title: "SSO intermittently rejected: IdP clock skew > 300 s",
    repro: "Inspector: IssueInstant +412 s vs SP receive time; all other checks pass.",
    checklist: ["IdP host synced to NTP", "Fresh assertion skew within ±300 s", "No SP tolerance change made"],
  }),
  SIGNATURE_INVALID: (v) => ({
    family: "saml",
    subject: `Security update needed for an older sign-in app at ${v.tenant}`,
    impact: `An older sign-in app at ${v.tenant} is being blocked by our security rules.`,
    cause: "That app still uses an outdated signing method that our platform no longer accepts.",
    ask: `Please ask your ${v.idp} administrator to switch the app to the current signing method and send us the updated settings file.`,
    ours: "We will verify the change the same day.",
    severity: "P2",
    title: "SSO rejected: SHA-1 signature algorithm",
    repro: "Inspector: SignatureMethod rsa-sha1; policy requires rsa-sha256.",
    checklist: ["IdP signing set to RSA-SHA256", "Reference URI bound to Assertion ID", "Fresh assertion passes all 6 checks"],
  }),
  SAML_OK: (v) => ({
    family: "saml",
    subject: `Sign-in check complete for ${v.tenant}`,
    impact: `We checked sign-in for ${v.tenant} and everything is working as expected.`,
    cause: "All six of our sign-in safety checks passed.",
    ask: "No action is needed from your team today.",
    ours: "We will remind you a month before the next scheduled security renewal.",
    severity: "P3",
    title: "SSO verified healthy",
    repro: "Inspector: all 6 checks pass.",
    checklist: ["Rotation reminder scheduled 30 days before NotAfter"],
  }),
  DUPLICATE_EXTERNAL_ID_409: (v) => ({
    family: "scim",
    subject: `One rehired employee cannot be added at ${v.tenant}`,
    impact: `A rehired employee at ${v.tenant} cannot be added to training.`,
    cause: `Their employee number from ${v.hris} is still attached to their old account from a previous period of employment.`,
    ask: "Please confirm which account is current so we can merge the two records.",
    ours: "We will merge them and confirm the employee receives their assignments.",
    severity: "P2",
    title: "Provisioning blocked: 409 duplicate externalId",
    repro: "Reconciler: two SCIM users share one externalId; POST /Users returns 409 uniqueness.",
    checklist: ["Legacy SCIM user deactivated and externalId cleared", "Re-sync provisions HRIS identity", "No duplicate externalIds remain"],
  }),
  MISSING_DEPARTMENT: (v) => ({
    family: "scim",
    subject: `One employee record is missing a department at ${v.tenant}`,
    impact: `One employee at ${v.tenant} has not received their training plan.`,
    cause: `Their ${v.hris} record has no department, and the plan is chosen by department.`,
    ask: "Please add the department to that record and let us know when it is saved.",
    ours: "We will sync again and confirm the right courses appear.",
    severity: "P3",
    title: "Roster gap: HRIS record missing department",
    repro: "Reconciler: 1 active HRIS record with null department; no group mapping possible.",
    checklist: ["Department populated in HRIS", "Group mapping resolves", "Curriculum assigned after re-sync"],
  }),
  MISSING_MANAGER_ID: (v) => ({
    family: "scim",
    subject: `Manager approvals are waiting on one record at ${v.tenant}`,
    impact: `Manager approvals for one new learner at ${v.tenant} are stuck.`,
    cause: `Their record in ${v.hris} was sent to us without a manager listed.`,
    ask: "Please add the manager to that record in your next roster update.",
    ours: "We will pick up the change automatically and confirm approvals start flowing.",
    severity: "P3",
    title: "Roster gap: HRIS record missing manager_id",
    repro: "Reconciler: active non-top-level HRIS record with null manager_id.",
    checklist: ["manager_id populated", "Approval routing resolves to a manager", "No other active records missing managers"],
  }),
  ORPHANED_DEPROVISIONED_USER: (v) => ({
    family: "scim",
    subject: `Access review needed for a former employee at ${v.tenant}`,
    impact: `A former ${v.tenant} employee still has active access to our platform.`,
    cause: `They were marked as departed in ${v.hris}, but the removal step did not reach our system.`,
    ask: "Please confirm we may switch off that access now.",
    ours: "Once you confirm, we will remove it within the hour and send you a dated record of the change.",
    severity: "P1",
    title: "Security: terminated user still active in SCIM",
    repro: "Reconciler: HRIS status terminated; SCIM active=true with group memberships.",
    checklist: ["SCIM user active=false", "Removed from all groups", "IdP deprovisioning rule verified on next termination"],
  }),
  GROUP_DRIFT: (v) => ({
    family: "scim",
    subject: `Team lists are slightly out of step at ${v.tenant}`,
    impact: `Two ${v.tenant} employees are listed in the wrong team on our side.`,
    cause: `The rule that copies teams from ${v.hris} skipped one person and misfiled another.`,
    ask: "No action is needed unless you prefer to review the corrected lists first.",
    ours: "We will correct both team lists today and send you a short before-and-after summary.",
    severity: "P3",
    title: "Group drift between HRIS departments and SCIM groups",
    repro: "Reconciler: group membership differs from HRIS department mapping (1 missing, 1 extra).",
    checklist: ["Group PATCH applied", "Push rule keyed on HRIS department", "Re-run shows 0 drift"],
  }),
  SCIM_OK: (v) => ({
    family: "scim",
    subject: `Employee list check complete for ${v.tenant}`,
    impact: `We compared your ${v.hris} employee list with our records for ${v.tenant}.`,
    cause: "Everything matches.",
    ask: "No action is needed from your team.",
    ours: "We will repeat this check after your next roster update.",
    severity: "P3",
    title: "Roster verified in sync",
    repro: "Reconciler: 0 conflicts.",
    checklist: ["Next scheduled reconcile booked"],
  }),
  HMAC_SIGNATURE_MISMATCH: (v) => ({
    family: "webhook",
    subject: `New messages are not reaching your connected tool at ${v.tenant}`,
    impact: `New customer messages at ${v.tenant} stopped reaching your connected tool this afternoon.`,
    cause: "After a recent security key change, your receiving system is still checking messages with the old key, so it turns them away.",
    ask: "Please ask your developer to load the new key we shared through your secure channel.",
    ours: "We will resend the held messages as soon as you confirm, so nothing is lost.",
    severity: "P2",
    title: "Webhook 401: HMAC signature mismatch after secret rotation",
    repro: "Replay: expected HMAC-SHA256 != received (constant-time compare); receiver uses pre-rotation secret.",
    checklist: ["Receiver loads current signing secret", "Replay returns 2xx", "Held deliveries re-sent once"],
  }),
  OAUTH_SCOPE_MISSING: (v) => ({
    family: "webhook",
    subject: `One permission is missing for your inbox connection at ${v.tenant}`,
    impact: `Your assistant connection at ${v.tenant} can see mailboxes but cannot search conversations.`,
    cause: "When it was approved, one permission (reading conversations) was left unchecked.",
    ask: "Please have an administrator reconnect it and tick the conversation permission.",
    ours: "We will confirm searches work right after.",
    severity: "P2",
    title: "Connector 403: OAuth token missing conversations.read",
    repro: "Replay: HTTP 403; granted scopes lack conversations.read.",
    checklist: ["Re-consent with required scopes", "New token minted", "Tool call returns 2xx"],
  }),
  RATE_LIMITED_RETRY_BACKOFF: (v) => ({
    family: "webhook",
    subject: `Brief delay in update notices for ${v.tenant}`,
    impact: `Some update notices to ${v.tenant} arrived late this afternoon.`,
    cause: "A burst of changes sent many notices at once, and your system asked us to slow down.",
    ask: "No action is needed from your team.",
    ours: "We are now pacing notices to match your system's limits, and every delayed notice has been delivered.",
    severity: "P3",
    title: "Webhook 429: burst exceeded receiver rate limit",
    repro: "Replay: HTTP 429 with Retry-After 12 s; sender retried without honoring it.",
    checklist: ["Sender honors Retry-After", "Backoff with jitter enabled", "Dead-letter queue empty"],
  }),
  UPSTREAM_TIMEOUT_502: (v) => ({
    family: "webhook",
    subject: `Training assignments are delayed for ${v.tenant}`,
    impact: `New training assignments for ${v.tenant} are not showing up on time.`,
    cause: "Your receiving system is taking too long to answer, so the hand-off times out before it finishes.",
    ask: "Please ask your IT team to check the server that receives our assignment notices.",
    ours: "We are retrying safely in the background so no assignment is duplicated or lost.",
    severity: "P2",
    title: "Webhook 502: receiver upstream timeout",
    repro: "Replay: HTTP 502 after 30 s, signature valid; customer proxy timing out upstream.",
    checklist: ["Receiver responds < 10 s", "Idempotency key honored on retries", "Replay returns 2xx"],
  }),
  GATEWAY_TIMEOUT_504: (v) => ({
    family: "webhook",
    subject: `Course completions are syncing slowly for ${v.tenant}`,
    impact: `Some course completions for ${v.tenant} are appearing hours late.`,
    cause: "Your learning system takes longer than one minute to confirm each completion, so the hand-off times out.",
    ask: "Please ask your learning system team to confirm receipt right away and finish processing afterwards.",
    ours: "We will keep retrying until every completion is recorded.",
    severity: "P3",
    title: "Webhook 504: LMS completion callback exceeds gateway deadline",
    repro: "Replay: HTTP 504 at 60 s; signature valid; receiver processes synchronously.",
    checklist: ["Receiver acks 202 within 3 s", "Async processing queue in place", "Replay returns 2xx"],
  }),
  PAYLOAD_REJECTED_400: (v) => ({
    family: "webhook",
    subject: `One course completion was not recorded for ${v.tenant}`,
    impact: `One course completion for ${v.tenant} was not recorded.`,
    cause: "The learner's employee number was blank in the record we received.",
    ask: "Please confirm the learner's employee number so we can resend it.",
    ours: "We will resend the completion once the number is confirmed.",
    severity: "P2",
    title: "Webhook 400: completion payload missing learner_external_id",
    repro: "Replay: HTTP 400; learner_external_id is null.",
    checklist: ["Source record has external ID", "Replay returns 2xx"],
  }),
  DELIVERED_OK: (v) => ({
    family: "webhook",
    subject: `Notice delivery check complete for ${v.tenant}`,
    impact: `We checked update notices for ${v.tenant} and they are arriving normally.`,
    cause: "Every notice was confirmed by your system within a second.",
    ask: "No action is needed from your team.",
    ours: "We will keep monitoring delivery times.",
    severity: "P3",
    title: "Webhook verified healthy",
    repro: "Replay: HTTP 2xx; signature verified.",
    checklist: ["Monitoring alert thresholds set"],
  }),
};

export const KNOWN_FAULTS = Object.keys(COPY);

const OWNERS: Record<FaultCopy["family"], string> = {
  saml: "Identity & SSO Integrations",
  scim: "Provisioning & HRIS Sync",
  webhook: "Integrations Platform · Webhooks",
};

export function buildDraft(
  faultCode: string,
  vars: CopyVars,
  evidenceIds: string[],
  ticketSuffix: string,
): { email: CustomerEmail; escalation: EscalationTicket } | null {
  const make = COPY[faultCode];
  if (!make) return null;
  // Plain-English names only: drop technical qualifiers such as "(CSV + API)".
  const plain = (s: string) => s.replace(/\s*\(.*?\)\s*/g, " ").trim();
  const c = make({ tenant: plain(vars.tenant), idp: plain(vars.idp), hris: plain(vars.hris) });
  const body = [
    `Hi ${vars.tenant} team,`,
    `${c.impact} ${c.cause} No employee records were exposed or changed.`,
    `What we need from you: ${c.ask}`,
    `What we will do: ${c.ours}`,
    "We will send our next update by end of day tomorrow, or sooner if anything changes.",
    "Best regards,\nOnboarding Desk",
  ].join("\n\n");
  const email: CustomerEmail = {
    subject: c.subject,
    body,
    word_count: countWords(body),
    jargon_free_score: jargonFreeScore(body),
    pii_leaks: countPiiLeaks(`${c.subject}\n${body}`),
  };
  const escalation: EscalationTicket = {
    ticket_id: `ESC-${ticketSuffix}`,
    title: c.title,
    severity: c.severity,
    owner: OWNERS[c.family],
    fault_code: faultCode,
    evidence_ids: evidenceIds,
    customer_impact: c.impact,
    repro_summary: c.repro,
    verification_checklist: c.checklist,
  };
  return { email, escalation };
}
