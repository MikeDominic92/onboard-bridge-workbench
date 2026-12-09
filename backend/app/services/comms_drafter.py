"""Evidence-gated communications drafter (deterministic ``mock`` mode).

Builds two artifacts from verified evidence only:

1. a plain-English HR/Legal customer email (<= 150 words, no protocol jargon,
   no punctuation dashes), and
2. a structured engineering escalation ticket.

Nothing is ever sent: every draft waits for a named human approver.
"""

from __future__ import annotations

import re
from typing import Any

from ..db import canonical_json, sha256_hex
from ..guardrails.policy import (
    WORD_LIMIT,
    count_words,
    has_punctuation_dash,
    scrub_pii,
    score_jargon_free,
    validate_draft_policy,
)


class DraftBlockedError(Exception):
    """Raised when policy forbids drafting (maps to HTTP 422)."""

    def __init__(self, code: str, message: str, policy: dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.policy = policy or {}

    def to_detail(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "policy": self.policy}


SIGN_OFF = "Warm regards,\nThe OnboardBridge Onboarding Team"
CLOSING = (
    "We will confirm by email as soon as everything works again and share a short summary for your records. "
    "Your employee records remain safe, and nothing will change without your approval."
)

# Each template: subject, what happened (plain English), what we did, what we need.
TEMPLATES: dict[str, dict[str, str]] = {
    # ---------------------------------------------------------------- SAML
    "EXPIRED_X509_CERT": {
        "subject": "Action needed: employee sign in paused by an expired security certificate",
        "what": "Some of your employees cannot sign in to {product} through your company login right now. The security certificate your login provider uses to vouch for each person has expired, so our system can no longer trust new sign ins.",
        "ours": "We have paused reminder emails so nobody is chased for a deadline they cannot meet.",
        "yours": "Could your identity administrator create a new certificate in your login provider and share it with us? It usually takes fifteen minutes.",
        "component": "saml",
    },
    "ENTITY_ID_MISMATCH": {
        "subject": "Quick fix needed: your company login is pointed at the wrong app name",
        "what": "Your employees are reaching your company login, but the sign in is being sent back with a different application name than the one we expect for {tenant}. Our system rejects it to keep your account protected.",
        "ours": "We have confirmed the exact name that should be used and attached it to this message.",
        "yours": "Could your identity administrator paste that name into the app settings in your login provider? It takes about five minutes.",
        "component": "saml",
    },
    "ACS_URL_DRIFT": {
        "subject": "Quick fix needed: your company login is sending people to an old address",
        "what": "After a recent move to a new web address, your company login is still sending employees to our old sign in address for {tenant}. Our system turns those requests away, so people see an error instead of {product}.",
        "ours": "We have confirmed the correct address and included it with this message.",
        "yours": "Could your identity administrator update the reply address in the login app settings? It takes about five minutes.",
        "component": "saml",
    },
    "MISSING_NAME_ID": {
        "subject": "Action needed: some sign ins arrive without the employee's identity",
        "what": "When some employees sign in to {product}, your company login is not telling us who they are. Without their work email we cannot match them to their account, so they cannot reach their assigned courses.",
        "ours": "We have listed the affected sign in attempts and kept their training progress safe.",
        "yours": "Could your identity administrator set the login app to share each person's work email address? It usually takes ten minutes.",
        "component": "saml",
    },
    "CLOCK_SKEW_EXCEEDED": {
        "subject": "Action needed: a clock difference is blocking employee sign in",
        "what": "Some sign ins to {product} are being refused because the clock on your company login server is several minutes off from the real time. For safety, we only accept sign ins created within five minutes of the current time.",
        "ours": "We have measured the difference and shared the exact timings with our engineers.",
        "yours": "Could your IT team check that the login server syncs its clock with a standard time service? This is usually a quick setting change.",
        "component": "saml",
    },
    "INVALID_SIGNATURE_OR_XML": {
        "subject": "Action needed: sign in messages from your login provider look damaged",
        "what": "The sign in messages your company login sends to {product} are arriving incomplete or without a valid security seal. Our system cannot confirm they really came from your login provider, so it blocks them to protect your account.",
        "ours": "We have kept a safe copy of the failed attempts for your team to review.",
        "yours": "Could your identity administrator download fresh connection settings from the login provider and share them with us? It takes about ten minutes.",
        "component": "saml",
    },
    "VALID": {
        "subject": "Good news: employee sign in is working normally",
        "what": "We reviewed the recent sign in activity for {tenant} and everything is working as expected. Your company login is sending complete, trusted information, and employees can reach {product} without trouble.",
        "ours": "We will keep watching sign in health and will reach out early if anything changes.",
        "yours": "No action is needed from your team today. If anyone reports trouble, reply here and we will look right away.",
        "component": "saml",
    },
    # ---------------------------------------------------------------- SCIM / HRIS
    "SCIM_409_DUPLICATE_EXTERNAL_ID": {
        "subject": "Action needed: one new hire is listed twice in your employee records",
        "what": "One of your new hires could not be added to {product} because your HR system sent the same employee number for two different people. This often happens after a rehire. Until it is resolved, that person will not receive their required training.",
        "ours": "We have paused the duplicate entry so no account is overwritten.",
        "yours": "Could your HR system owner confirm which record is current and retire the other one?",
        "component": "scim",
    },
    "ORPHANED_DEPROVISIONED_USER": {
        "subject": "Action needed: a former employee still has an active account",
        "what": "A person who has left {tenant} still has an active account in {product}. Your HR system shows them as departed, but the update to switch off their access did not reach us.",
        "ours": "As a precaution, we have flagged the account for removal and recorded the details for your audit trail.",
        "yours": "Could your HR or IT team confirm we may switch off this account today? We can also review your offboarding connection together.",
        "component": "scim",
    },
    "MISSING_MANAGER_ID": {
        "subject": "Action needed: some employee records are missing a manager",
        "what": "A few employee records sent from your HR system to {product} do not list a manager. Without one, we cannot send manager reminders, approvals, or completion reports, so those employees may fall behind on required training.",
        "ours": "We have listed the affected records and kept their assignments in place.",
        "yours": "Could your HR team add the missing managers in your HR system before the next nightly update?",
        "component": "scim",
    },
    "MISSING_DEPARTMENT": {
        "subject": "Action needed: some employee records are missing a department",
        "what": "A few employee records sent from your HR system to {product} do not include a department. Department decides which courses and policies each person receives, so these employees may not get the training meant for their team.",
        "ours": "We have listed the affected records and will assign their courses as soon as the field is filled.",
        "yours": "Could your HR team add the missing departments before the next nightly update?",
        "component": "scim",
    },
    "GROUP_MEMBERSHIP_DRIFT": {
        "subject": "Heads up: some team lists no longer match your HR system",
        "what": "Some team lists in {product} no longer match the teams in your HR system for {tenant}. This usually happens when someone edits a team by hand. As a result, a few people may see the wrong courses or miss ones meant for them.",
        "ours": "We have compared both lists and prepared the corrections.",
        "yours": "Could your HR team confirm your HR system is the source of truth so we can apply the corrections?",
        "component": "scim",
    },
    "SYNC_CLEAN": {
        "subject": "Good news: your employee records are fully in sync",
        "what": "We compared the employee records in your HR system with the accounts in {product} for {tenant}, and everything matches. New hires, departures, managers, departments, and teams are all up to date.",
        "ours": "We will keep checking after every nightly update and will reach out early if anything changes.",
        "yours": "No action is needed from your team today. If anyone reports a missing course, reply here and we will look right away.",
        "component": "scim",
    },
    # ---------------------------------------------------------------- webhooks
    "HMAC_SIGNATURE_MISMATCH": {
        "subject": "Action needed: automatic updates are failing a security check",
        "what": "Automatic updates from {product} to your connected system for {tenant} are being turned away. Each update carries a security seal based on a shared secret, and the secret on your side no longer matches ours, often after a recent rotation.",
        "ours": "We have saved every rejected update so nothing is lost.",
        "yours": "Could your integration owner copy the current secret from your {product} settings into the receiving system? We will then replay the saved updates.",
        "component": "webhook",
    },
    "OAUTH_SCOPE_MISMATCH": {
        "subject": "Action needed: the connected inbox needs one more permission",
        "what": "The connection between {product} and your shared inbox for {tenant} is being refused because it was approved without one permission it needs. It can read conversations but cannot update them, so new messages are not being processed.",
        "ours": "We have identified the exact permission and paused retries to avoid noise.",
        "yours": "Could an administrator reconnect the inbox and approve the full permission list? It takes about two minutes.",
        "component": "webhook",
    },
    "AUTH_TOKEN_REJECTED": {
        "subject": "Action needed: the connection to your system needs a fresh login",
        "what": "Automatic updates from {product} to your connected system for {tenant} are being refused because the access key your system gave us has expired or was replaced. The updates themselves are correct and safely stored.",
        "ours": "We have saved every refused update so nothing is lost.",
        "yours": "Could your integration owner issue a new access key and add it in your {product} settings? We will then resend the saved updates right away.",
        "component": "webhook",
    },
    "RATE_LIMIT_429_BACKOFF": {
        "subject": "Heads up: your system asked us to slow down updates",
        "what": "During a busy period, your connected system for {tenant} asked {product} to send updates more slowly. We are respecting that request, so some updates are arriving a few minutes later than usual. Nothing has been lost.",
        "ours": "We are spacing out retries automatically and will catch up as soon as capacity allows.",
        "yours": "No urgent action is needed. If these delays matter for your team, your IT team may want to raise the limit on the receiving system.",
        "component": "webhook",
    },
    "BAD_PAYLOAD_400": {
        "subject": "Action needed: your system is rejecting some updates as incomplete",
        "what": "Some automatic updates from {product} to your connected system for {tenant} are being rejected as incomplete. A required field is missing for a few records, so your system cannot accept them.",
        "ours": "We have saved the rejected updates and identified the field that needs attention.",
        "yours": "Could your integration owner confirm which fields your system requires? Once we agree on the format, we will resend everything that was held back.",
        "component": "webhook",
    },
    "UPSTREAM_GATEWAY_502_504": {
        "subject": "Heads up: your receiving system is timing out on some updates",
        "what": "Some automatic updates from {product} to your connected system for {tenant} did not go through because your system took too long to respond. This is usually temporary, and records such as assignments or completions may appear late.",
        "ours": "We are retrying automatically on a gentle schedule and have saved every update so nothing is lost.",
        "yours": "Could your IT team check whether the receiving system was busy or under maintenance? We will confirm once everything has caught up.",
        "component": "webhook",
    },
    "DELIVERY_OK": {
        "subject": "Good news: automatic updates are flowing normally",
        "what": "We reviewed recent automatic updates from {product} to your connected system for {tenant}. Every update passed its security check and was accepted on the first try.",
        "ours": "We will keep watching delivery health and will reach out early if anything changes.",
        "yours": "No action is needed from your team today. If anyone notices a missing record, reply here and we will look right away.",
        "component": "webhook",
    },
}

ENGINEERING = {
    "saml": {
        "owner": "Identity Integrations (SAML SSO)",
        "checklist": [
            "Attach inspector output and evidence IDs to the ticket",
            "Compare IdP metadata (certificate, entity ID, ACS URL) with SP configuration",
            "Reproduce with a pilot user in a sandbox tenant",
            "Confirm fix with a successful test login before closing",
        ],
    },
    "scim": {
        "owner": "Provisioning (SCIM and HRIS Sync)",
        "checklist": [
            "Attach reconciler diff and evidence IDs to the ticket",
            "Identify the HRIS record(s) and SCIM user IDs involved",
            "Apply the correction from the HRIS source of truth only",
            "Re-run the sync and confirm status returns to healthy",
        ],
    },
    "webhook": {
        "owner": "Platform Webhooks and Connectors",
        "checklist": [
            "Attach replay output, HMAC comparison, and evidence IDs",
            "Run the 20-line urllib repro against a staging receiver",
            "Confirm retry policy and dead-letter queue state",
            "Replay held deliveries once the root cause is fixed",
        ],
    },
}

TECHNICAL_SUMMARY = {
    "EXPIRED_X509_CERT": "IdP signing certificate NotAfter is earlier than the assertion reference time; SP rejects the XMLSignature trust chain.",
    "ENTITY_ID_MISMATCH": "Assertion Audience/Issuer does not equal the configured SP/IdP entity IDs; AudienceRestriction check fails.",
    "ACS_URL_DRIFT": "Response Destination and SubjectConfirmationData Recipient point to a legacy ACS URL.",
    "MISSING_NAME_ID": "Assertion Subject lacks a NameID value; SP cannot resolve the principal.",
    "CLOCK_SKEW_EXCEEDED": "IssueInstant/Conditions window deviates more than 300s from SP reference clock.",
    "INVALID_SIGNATURE_OR_XML": "Response failed safe XML parsing or the ds:Signature block is missing, truncated, or not decodable.",
    "VALID": "All SAML checks pass.",
    "SCIM_409_DUPLICATE_EXTERNAL_ID": "POST /Users returns 409 Conflict: externalId or userName already bound to another SCIM resource.",
    "ORPHANED_DEPROVISIONED_USER": "HRIS termination not propagated; SCIM user remains active=true.",
    "MISSING_MANAGER_ID": "HRIS roster rows lack manager employee ID; enterprise extension manager.value is empty.",
    "MISSING_DEPARTMENT": "HRIS roster rows lack department; enterprise extension department is empty.",
    "GROUP_MEMBERSHIP_DRIFT": "SCIM /Groups membership diverges from HRIS group assignments.",
    "SYNC_CLEAN": "HRIS roster and SCIM resources reconcile with zero conflicts.",
    "HMAC_SIGNATURE_MISMATCH": "Receiver-computed HMAC-SHA256 over canonical JSON body differs from the X-OnboardBridge-Signature header.",
    "OAUTH_SCOPE_MISMATCH": "Receiver returned 403; granted OAuth scopes do not include the required scope.",
    "AUTH_TOKEN_REJECTED": "Receiver returned 401 with a valid or absent HMAC; bearer credential expired or revoked.",
    "RATE_LIMIT_429_BACKOFF": "Receiver returned 429; exponential backoff honoring Retry-After applied.",
    "BAD_PAYLOAD_400": "Receiver returned 400; request body fails receiver schema validation.",
    "UPSTREAM_GATEWAY_502_504": "Receiver gateway returned 502/504; upstream timeout, retry with backoff.",
    "DELIVERY_OK": "2xx delivery with valid HMAC signature.",
}

SEVERITY_TO_PRIORITY = {
    "EXPIRED_X509_CERT": "P1",
    "INVALID_SIGNATURE_OR_XML": "P1",
    "SCIM_409_DUPLICATE_EXTERNAL_ID": "P1",
    "ORPHANED_DEPROVISIONED_USER": "P1",
    "HMAC_SIGNATURE_MISMATCH": "P1",
    "ENTITY_ID_MISMATCH": "P2",
    "ACS_URL_DRIFT": "P2",
    "MISSING_NAME_ID": "P2",
    "OAUTH_SCOPE_MISMATCH": "P2",
    "AUTH_TOKEN_REJECTED": "P2",
    "UPSTREAM_GATEWAY_502_504": "P2",
    "MISSING_MANAGER_ID": "P2",
    "CLOCK_SKEW_EXCEEDED": "P3",
    "MISSING_DEPARTMENT": "P3",
    "GROUP_MEMBERSHIP_DRIFT": "P3",
    "RATE_LIMIT_429_BACKOFF": "P3",
    "BAD_PAYLOAD_400": "P3",
}

_NAME_OK = re.compile(r"^[A-Za-z][A-Za-z .'&]{0,60}$")


def _clean_label(value: str | None, fallback: str) -> str:
    """Use a caller-supplied name only if it is short, plain, and PII free."""
    v = (value or "").strip()
    if not v:
        return fallback
    _, report = scrub_pii(v)
    if report["pii_detected"] or not _NAME_OK.match(v):
        return fallback
    return v


def supported_fault_codes() -> list[str]:
    return list(TEMPLATES.keys())


def draft_communications(
    fault_code: str,
    verified_root_cause: bool,
    evidence_ids: list[str] | None,
    tenant_name: str | None = None,
    contact_name: str | None = None,
    product_label: str | None = None,
    profile_id: str | None = None,
) -> dict[str, Any]:
    evidence = [e for e in (evidence_ids or []) if isinstance(e, str) and e.strip()]
    if not verified_root_cause or not evidence:
        policy = validate_draft_policy("", bool(verified_root_cause), evidence)
        raise DraftBlockedError(
            "UNVERIFIED_ROOT_CAUSE",
            "Drafting is blocked: the root cause must be verified by a deterministic inspector and cite at least one evidence ID.",
            policy,
        )

    code = (fault_code or "").strip().upper()
    if code not in TEMPLATES:
        raise DraftBlockedError("UNKNOWN_FAULT_CODE", f"No verified template exists for fault code '{fault_code}'.")
    t = TEMPLATES[code]
    tenant = _clean_label(tenant_name, "your team")
    contact = _clean_label(contact_name, "there").split(" ")[0]
    product = _clean_label(product_label, "our platform")

    fill = {"tenant": tenant, "product": product}
    body = "\n\n".join(
        [
            f"Hi {contact},",
            t["what"].format(**fill),
            t["ours"].format(**fill) + " " + t["yours"].format(**fill),
            CLOSING,
            SIGN_OFF,
        ]
    )
    subject = t["subject"].format(**fill)
    # Belt and braces: scrub the final text even though inputs were sanitized.
    body, _ = scrub_pii(body)
    policy = validate_draft_policy(body, True, evidence)

    component = t["component"]
    eng = ENGINEERING[component]
    priority = SEVERITY_TO_PRIORITY.get(code, "P4")
    draft_id = "DRAFT-" + sha256_hex(canonical_json({"code": code, "tenant": tenant, "evidence": evidence, "profile": profile_id}))[:10].upper()

    return {
        "draft_id": draft_id,
        "profile_id": profile_id,
        "fault_code": code,
        "status": "pending_human_approval",
        "autonomous_send_executed": False,
        "customer_email": {
            "subject": subject,
            "body": body,
            "word_count": count_words(body),
            "word_limit": WORD_LIMIT,
            "jargon_free_score": score_jargon_free(body),
            "pii_leak_count": policy["pii_leak_count"],
            "dash_free": not has_punctuation_dash(body),
        },
        "engineering_escalation": {
            "title": f"[{priority}] {tenant}: {code}",
            "severity": priority,
            "repro_summary": TECHNICAL_SUMMARY[code],
            "evidence_ids": evidence,
            "suggested_owner": eng["owner"],
            "checklist": list(eng["checklist"]),
        },
        "policy_checks": policy["checks"],
        "policy_allowed": policy["allowed"],
    }
