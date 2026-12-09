"""Deterministic synthetic seed (``seed=20261207``).

Produces exactly: 12 tenants, 48 HRIS users, 18 SAML traces (6 valid / 12
faulted), 30 SCIM sync runs, 24 webhook deliveries, 24 integration events, and
4 genesis-chained audit receipts. Running it twice with ``reset=True`` yields
byte-identical rows and receipt hashes.
"""

from __future__ import annotations

import json
import random
from datetime import timedelta
from typing import Any

from sqlalchemy import select

from .config import DEMO_REFERENCE_TIME, get_settings
from .db import (
    AuditReceipt,
    CustomerTenant,
    DraftApproval,
    IssuedDraft,
    HrisUser,
    IntegrationEvent,
    SamlDiagnostic,
    ScimSyncRun,
    WebhookDelivery,
    append_receipt,
    canonical_json,
    init_db,
    session_scope,
    sha256_hex,
    table_counts,
)
from .profiles import load_profiles
from .services.saml_inspector import inspect_saml
from .services.scim_reconciler import reconcile_scim
from .services.webhook_replay import replay_webhook
from .synthetic import build_saml_response, parse_z, iso_z, scim_snapshot, tenant_endpoints, webhook_fixture

PROFILE_SHORT = {
    "ethena-compliance-saas": "ethena",
    "helpscout-solutions-mcp": "helpscout",
    "doppler-secrets-onboarding": "doppler",
    "lms-hris-onboarding": "lms",
}

# Two additional fictional tenants per preset (the primary comes from profiles/*.json).
SECONDARY_TENANTS = {
    "ethena-compliance-saas": [("tn-stonebridge", "Stonebridge Mutual Insurance", "stonebridge-mutual.invalid"), ("tn-alderbrook", "Alderbrook Health Partners", "alderbrook-health.invalid")],
    "helpscout-solutions-mcp": [("tn-lumenbay", "Lumen Bay Travel", "lumenbay-travel.invalid"), ("tn-copperleaf", "Copperleaf Home Goods", "copperleaf-home.invalid")],
    "doppler-secrets-onboarding": [("tn-ironvale", "Ironvale Robotics", "ironvale-robotics.invalid"), ("tn-brightkite", "Brightkite Analytics", "brightkite-analytics.invalid")],
    "lms-hris-onboarding": [("tn-tidewater", "Tidewater Manufacturing", "tidewater-mfg.invalid"), ("tn-silverline", "Silverline Retail Group", "silverline-retail.invalid")],
}

# (fault, tenant index, variant) per preset. Index 0 is the primary tenant; the
# first row is the profile's recommended focus.
SAML_PLAN = {
    "ethena-compliance-saas": [("EXPIRED_X509_CERT", 0, "default"), ("EXPIRED_X509_CERT", 1, "recent"), ("ENTITY_ID_MISMATCH", 2, "default"), ("VALID", 0, "default"), ("VALID", 1, "default")],
    "helpscout-solutions-mcp": [("ENTITY_ID_MISMATCH", 0, "default"), ("INVALID_SIGNATURE_OR_XML", 0, "tampered"), ("VALID", 0, "default"), ("VALID", 2, "default")],
    "doppler-secrets-onboarding": [("ACS_URL_DRIFT", 0, "default"), ("ACS_URL_DRIFT", 1, "recipient"), ("INVALID_SIGNATURE_OR_XML", 2, "truncated"), ("VALID", 0, "default")],
    "lms-hris-onboarding": [("CLOCK_SKEW_EXCEEDED", 0, "default"), ("CLOCK_SKEW_EXCEEDED", 1, "past"), ("MISSING_NAME_ID", 0, "default"), ("MISSING_NAME_ID", 2, "empty"), ("VALID", 0, "default")],
}

SCIM_PLAN = {
    "ethena-compliance-saas": ["SCIM_409_DUPLICATE_EXTERNAL_ID"] * 3 + ["MISSING_DEPARTMENT", "GROUP_MEMBERSHIP_DRIFT"] + ["SYNC_CLEAN"] * 3,
    "helpscout-solutions-mcp": ["GROUP_MEMBERSHIP_DRIFT"] * 2 + ["MISSING_DEPARTMENT"] * 2 + ["SCIM_409_DUPLICATE_EXTERNAL_ID", "SYNC_CLEAN", "ORPHANED_DEPROVISIONED_USER"],
    "doppler-secrets-onboarding": ["ORPHANED_DEPROVISIONED_USER"] * 3 + ["GROUP_MEMBERSHIP_DRIFT"] * 2 + ["SCIM_409_DUPLICATE_EXTERNAL_ID", "SYNC_CLEAN", "MISSING_MANAGER_ID"],
    "lms-hris-onboarding": ["MISSING_MANAGER_ID"] * 4 + ["MISSING_DEPARTMENT"] * 2 + ["ORPHANED_DEPROVISIONED_USER"],
}

WEBHOOK_PLAN = {
    "ethena-compliance-saas": ["UPSTREAM_GATEWAY_502", "UPSTREAM_GATEWAY_502", "UPSTREAM_GATEWAY_504", "DELIVERY_OK", "DELIVERY_OK", "BAD_PAYLOAD_400"],
    "helpscout-solutions-mcp": ["HMAC_SIGNATURE_MISMATCH", "HMAC_SIGNATURE_MISMATCH", "OAUTH_SCOPE_MISMATCH", "OAUTH_SCOPE_MISMATCH", "DELIVERY_OK", "AUTH_TOKEN_REJECTED"],
    "doppler-secrets-onboarding": ["RATE_LIMIT_429_BACKOFF"] * 3 + ["HMAC_SIGNATURE_MISMATCH", "AUTH_TOKEN_REJECTED", "UPSTREAM_GATEWAY_502"],
    "lms-hris-onboarding": ["UPSTREAM_GATEWAY_504", "UPSTREAM_GATEWAY_504", "BAD_PAYLOAD_400", "BAD_PAYLOAD_400", "OAUTH_SCOPE_MISMATCH", "AUTH_TOKEN_REJECTED"],
}

WEBHOOK_EVENT_TYPE = {
    "ethena-compliance-saas": "assignment.created",
    "helpscout-solutions-mcp": "conversation.updated",
    "doppler-secrets-onboarding": "secret.rotation.completed",
    "lms-hris-onboarding": "course.completed",
}

EMPLOYEE_PREFIX = {
    "ethena-compliance-saas": "WD",
    "helpscout-solutions-mcp": "BH",
    "doppler-secrets-onboarding": "RP",
    "lms-hris-onboarding": "HR",
}

FIRST_NAMES = ["Avery", "Jordan", "Riley", "Morgan", "Casey", "Quinn", "Rowan", "Sasha", "Emery", "Harper", "Kai", "Logan", "Parker", "Reese", "Skyler", "Tatum"]
LAST_NAMES = ["Ashdown", "Brightwell", "Calloway", "Dunmore", "Everly", "Fairbanks", "Galloway", "Holloway", "Ivers", "Juniper", "Kestrel", "Lindqvist", "Marlow", "Northcott", "Okafor", "Prescott"]
DEPARTMENTS = ["People Operations", "Finance", "Legal", "Engineering", "Customer Success", "Sales", "Security", "Operations"]
TITLES = ["Director", "Manager", "Specialist", "Analyst", "Coordinator", "Engineer"]
LOCATIONS = ["Remote US", "Remote EU", "Austin Hub", "Dublin Hub", "Toronto Hub"]
REGIONS = ["us-east", "us-west", "eu-west", "ca-central"]

# Six integration events per preset: (category, severity, status, title, detail, ref_type, ref_index)
EVENT_PLAN: dict[str, list[tuple[str, str, str, str, str, str, str]]] = {
    "ethena-compliance-saas": [
        ("saml", "critical", "open", "Okta signing certificate expired; employee sign in failing", "Every new sign in since 06:00 UTC is rejected at signature trust validation.", "saml", "saml-ethena-01"),
        ("scim", "critical", "open", "Workday push rejected a rehire with SCIM 409", "externalId already bound to a prior account; new hire has no training assignments.", "scim", "scim-ethena-01"),
        ("webhook", "critical", "open", "Assignment webhook failing with HTTP 502", "Customer gateway returns 502 for assignment.created deliveries.", "webhook", "wh-ethena-01"),
        ("webhook", "warning", "monitoring", "Assignment webhook latency above 8 seconds", "One delivery timed out with 504; retries scheduled with backoff.", "webhook", "wh-ethena-03"),
        ("hris", "info", "resolved", "Workday roster export completed", "Nightly roster export processed 4 employees for the primary tenant.", "scim", "scim-ethena-06"),
        ("saml", "info", "resolved", "Pilot group SSO test login succeeded", "Reference assertion passed every inspector check.", "saml", "saml-ethena-04"),
    ],
    "helpscout-solutions-mcp": [
        ("webhook", "critical", "open", "Conversation webhook HMAC signature mismatch", "Receiver rejects deliveries signed with the previous secret after rotation.", "webhook", "wh-helpscout-01"),
        ("webhook", "critical", "open", "MCP inbox connector denied with OAuth 403", "Token granted mailbox:read only; conversations:write is required.", "webhook", "wh-helpscout-03"),
        ("saml", "warning", "open", "POC sandbox SSO audience mismatch", "IdP app still points at the sandbox SP entity ID.", "saml", "saml-helpscout-01"),
        ("discovery", "info", "monitoring", "POC discovery trace captured 3 integration requirements", "Shared inbox routing, signed webhooks, and MCP write access confirmed with the buyer.", "webhook", "wh-helpscout-05"),
        ("scim", "warning", "monitoring", "Support team group membership drifted", "Manual group edit in the target app diverges from HRIS.", "scim", "scim-helpscout-01"),
        ("webhook", "info", "resolved", "Webhook delivery healthy after secret alignment", "Signed delivery accepted with 200 OK.", "webhook", "wh-helpscout-05"),
    ],
    "doppler-secrets-onboarding": [
        ("saml", "critical", "open", "Entra ID ACS URL drift after domain move", "Destination and Recipient still reference the legacy ACS URL.", "saml", "saml-doppler-01"),
        ("scim", "critical", "open", "Deprovisioned engineer still active in SCIM", "HRIS termination did not propagate; account remains active=true.", "scim", "scim-doppler-01"),
        ("webhook", "warning", "open", "Webhook deliveries throttled with HTTP 429", "Receiver returned Retry-After: 30; backoff schedule applied.", "webhook", "wh-doppler-01"),
        ("webhook", "warning", "monitoring", "Retry backoff schedule in progress", "Exponential backoff 30s, 60s, 120s, 240s, 480s with full jitter.", "webhook", "wh-doppler-02"),
        ("scim", "info", "resolved", "Platform group sync reconciled", "Group membership matches HRIS after re-push.", "scim", "scim-doppler-07"),
        ("saml", "info", "resolved", "Entra ID test login succeeded on the new tenant", "Reference assertion passed every inspector check.", "saml", "saml-doppler-04"),
    ],
    "lms-hris-onboarding": [
        ("scim", "critical", "open", "Roster sync rows missing manager ID", "Manager-routed reminders and approvals cannot be created for affected learners.", "scim", "scim-lms-01"),
        ("saml", "critical", "open", "SAML clock skew of 540 seconds on the login server", "IssueInstant is 9 minutes ahead of the SP reference clock.", "saml", "saml-lms-01"),
        ("webhook", "critical", "open", "LMS completion webhook timing out with HTTP 504", "course.completed callbacks exceed the receiver gateway timeout.", "webhook", "wh-lms-01"),
        ("scim", "warning", "monitoring", "Department missing on two roster rows", "Department-scoped curricula cannot be assigned until populated.", "scim", "scim-lms-05"),
        ("saml", "info", "resolved", "Learner SSO test login succeeded", "Reference assertion passed every inspector check.", "saml", "saml-lms-05"),
        ("hris", "info", "resolved", "HRIS CSV import completed", "Roster CSV export parsed with zero schema errors.", "scim", "scim-lms-02"),
    ],
}

BASE_TIME = parse_z(DEMO_REFERENCE_TIME)


def _ts(minutes: int) -> str:
    return iso_z(BASE_TIME + timedelta(minutes=minutes))


def _webhook_payload(profile_id: str, event_id: str, tenant_id: str, user: dict[str, Any], occurred_at: str, broken: bool) -> dict[str, Any]:
    et = WEBHOOK_EVENT_TYPE[profile_id]
    data: dict[str, Any]
    if profile_id == "ethena-compliance-saas":
        data = {"assignment_id": "asg-" + event_id[-2:], "course_id": "COURSE-WORKPLACE-CONDUCT-2027", "employee_id": user["employee_id"], "employee_email": user["email"], "due_date": "2027-01-15"}
    elif profile_id == "helpscout-solutions-mcp":
        data = {"conversation_id": "conv-" + event_id[-2:], "mailbox_id": "mbx-support", "customer_email": f"customer{event_id[-2:]}@shopper.example", "status": "active", "assignee_email": user["email"]}
    elif profile_id == "doppler-secrets-onboarding":
        data = {"project": "payments-api", "config": "prd", "secret_name": "DATABASE_URL", "rotated_by": user["email"], "version": 7}
    else:
        data = {"enrollment_id": "enr-" + event_id[-2:], "course_id": "COURSE-SAFETY-101", "learner_email": user["email"], "completed_at": occurred_at, "score": 92}
    if broken:
        # The 400 fixtures drop a field the receiver requires.
        data.pop(next(iter(data)))
    return {"event_id": event_id, "event_type": et, "tenant_id": tenant_id, "occurred_at": occurred_at, "data": data}


def _build(seed: int) -> dict[str, list[Any]]:
    rng = random.Random(seed)
    profiles = load_profiles()
    rows: dict[str, list[Any]] = {k: [] for k in ("tenants", "users", "saml", "scim", "webhooks", "events")}
    tenants_by_profile: dict[str, list[dict[str, Any]]] = {}
    users_by_tenant: dict[str, list[dict[str, Any]]] = {}
    used_ids: set[str] = set()
    name_pairs = [(f, l) for f in FIRST_NAMES for l in LAST_NAMES]
    rng.shuffle(name_pairs)

    for p_index, (pid, profile) in enumerate(profiles.items()):
        short = PROFILE_SHORT[pid]
        specs = [(profile["tenant_id"], profile["tenant_name"], profile["domain"])] + SECONDARY_TENANTS[pid]
        tenants_by_profile[pid] = []
        for t_index, (tid, tname, domain) in enumerate(specs):
            ep = tenant_endpoints(tid, domain)
            slug = tid.removeprefix("tn-")
            tenant = {
                "id": tid,
                "profile_id": pid,
                "name": tname,
                "domain": domain,
                "is_primary": t_index == 0,
                "primary_idp": profile["primary_idp"],
                "hris_source": profile["hris_source"],
                "sp_entity_id": ep["sp_entity_id"],
                "idp_entity_id": ep["idp_entity_id"],
                "acs_url": ep["acs_url"],
                "webhook_url": ep["webhook_url"],
                "webhook_secret_ref": f"whsec_demo_{slug}",
                "region": REGIONS[(p_index + t_index) % len(REGIONS)],
                "seats": rng.randrange(180, 4200, 10),
                "health_status": "blocked" if t_index == 0 else rng.choice(["healthy", "warning"]),
                "created_at": _ts(-60 * 24 * (30 + p_index * 3 + t_index)),
            }
            rows["tenants"].append(tenant)
            tenants_by_profile[pid].append(tenant)

            # 4 HRIS users per tenant.
            users = []
            prefix = EMPLOYEE_PREFIX[pid]
            for u_index in range(4):
                first, last = name_pairs.pop()
                while True:
                    emp = f"{prefix}-{rng.randrange(10000, 99999)}"
                    if emp not in used_ids:
                        used_ids.add(emp)
                        break
                dept = DEPARTMENTS[rng.randrange(len(DEPARTMENTS))]
                manager = f"{prefix}-00001" if u_index == 0 else users[0]["employee_id"]
                status = "terminated" if (pid == "doppler-secrets-onboarding" and t_index == 0 and u_index == 3) else "active"
                user = {
                    "id": f"hr-{slug}-{u_index + 1:02d}",
                    "tenant_id": tid,
                    "employee_id": emp,
                    "email": f"{first.lower()}.{last.lower()}@{domain}",
                    "display_name": f"{first} {last}",
                    "title": ("Head of " + dept) if u_index == 0 else f"{dept} {TITLES[rng.randrange(len(TITLES))]}",
                    "department": dept,
                    "manager_id": manager,
                    "status": status,
                    "location": LOCATIONS[rng.randrange(len(LOCATIONS))],
                    "start_date": f"20{rng.randrange(19, 27)}-{rng.randrange(1, 13):02d}-{rng.randrange(1, 29):02d}",
                }
                users.append(user)
                rows["users"].append(user)
            users_by_tenant[tid] = users

        # ---- SAML traces
        for n, (fault, t_idx, variant) in enumerate(SAML_PLAN[pid], start=1):
            tenant = tenants_by_profile[pid][t_idx]
            user = users_by_tenant[tenant["id"]][n % 4]
            trace_id = f"saml-{short}-{n:02d}"
            xml = build_saml_response(
                trace_key=f"{seed}:{trace_id}",
                tenant_id=tenant["id"],
                domain=tenant["domain"],
                name_id=user["email"],
                fault=fault,
                variant=variant,
                reference_time=DEMO_REFERENCE_TIME,
                issue_offset_seconds=-rng.randrange(5, 90),
                department=user["department"],
            )
            result = inspect_saml(xml, tenant["sp_entity_id"], tenant["acs_url"], DEMO_REFERENCE_TIME, tenant["idp_entity_id"])
            if result["primary_fault"] != fault:
                raise RuntimeError(f"Seed integrity: {trace_id} expected {fault}, got {result['primary_fault']}")
            rows["saml"].append(
                {
                    "id": trace_id,
                    "tenant_id": tenant["id"],
                    "profile_id": pid,
                    "label": f"{tenant['name']}: {result['fault_title']}",
                    "expected_fault": fault,
                    "detected_fault": result["primary_fault"],
                    "confidence": result["confidence"],
                    "raw_xml": xml,
                    "expected_entity_id": tenant["sp_entity_id"],
                    "expected_acs_url": tenant["acs_url"],
                    "expected_idp_issuer": tenant["idp_entity_id"],
                    "reference_time": DEMO_REFERENCE_TIME,
                    "created_at": _ts(-5 * n - 30 * p_index),
                }
            )

        # ---- SCIM runs
        for n, fault in enumerate(SCIM_PLAN[pid], start=1):
            tenant = tenants_by_profile[pid][0 if n == 1 else (n - 1) % 3]
            run_id = f"scim-{short}-{n:02d}"
            roster = [
                {
                    "employee_id": u["employee_id"],
                    "email": u["email"],
                    "display_name": u["display_name"],
                    "department": u["department"],
                    "manager_id": u["manager_id"],
                    "status": u["status"],
                    "groups": ["All Employees", f"Dept: {u['department']}"],
                }
                for u in users_by_tenant[tenant["id"]]
            ]
            affected = 1 + rng.randrange(0, 2)
            if fault == "ORPHANED_DEPROVISIONED_USER" and roster[affected]["status"] != "active":
                affected = 1
            snap = scim_snapshot(roster, fault, affected=affected, tenant_slug=tenant["id"])
            result = reconcile_scim(snap["hris_roster"], snap["scim_users"], snap["scim_groups"])
            if result["primary_fault"] != fault:
                raise RuntimeError(f"Seed integrity: {run_id} expected {fault}, got {result['primary_fault']}")
            rows["scim"].append(
                {
                    "id": run_id,
                    "tenant_id": tenant["id"],
                    "profile_id": pid,
                    "label": f"{tenant['name']}: {profile['hris_source']} sync {fault.replace('_', ' ').lower()}",
                    "expected_fault": fault,
                    "detected_fault": result["primary_fault"],
                    "status": result["status"],
                    "hris_count": result["summary"]["hris_count"],
                    "conflicts_count": result["summary"]["conflicts_count"],
                    "payload_json": canonical_json(snap),
                    "started_at": _ts(-15 * n - 45 * p_index),
                }
            )

        # ---- Webhook deliveries
        for n, plan_fault in enumerate(WEBHOOK_PLAN[pid], start=1):
            tenant = tenants_by_profile[pid][0 if n == 1 else (n - 1) % 3]
            user = users_by_tenant[tenant["id"]][n % 4]
            event_id = f"wh-{short}-{n:02d}"
            occurred = _ts(-7 * n - 20 * p_index)
            payload = _webhook_payload(pid, event_id, tenant["id"], user, occurred, broken=plan_fault == "BAD_PAYLOAD_400")
            fx = webhook_fixture(fault=plan_fault, payload=payload, secret=tenant["webhook_secret_ref"], target_url=tenant["webhook_url"])
            result = replay_webhook(
                payload,
                fx["http_status"],
                fx["signing_secret"],
                fx["received_signature"],
                fx["target_url"],
                fx["oauth_scope_required"],
                fx["oauth_scope_granted"],
                fx["retry_after_seconds"] or None,
            )
            expected = "UPSTREAM_GATEWAY_502_504" if plan_fault.startswith("UPSTREAM_GATEWAY") else plan_fault
            if result["fault_code"] != expected:
                raise RuntimeError(f"Seed integrity: {event_id} expected {expected}, got {result['fault_code']}")
            rows["webhooks"].append(
                {
                    "id": event_id,
                    "tenant_id": tenant["id"],
                    "profile_id": pid,
                    "label": f"{tenant['name']}: {payload['event_type']} returned HTTP {fx['http_status']}",
                    "event_type": payload["event_type"],
                    "target_url": fx["target_url"],
                    "http_status": fx["http_status"],
                    "payload_json": canonical_json(payload),
                    "received_signature": fx["received_signature"],
                    "signing_secret_ref": fx["signing_secret"],
                    "oauth_scope_required": fx["oauth_scope_required"],
                    "oauth_scope_granted": fx["oauth_scope_granted"],
                    "retry_after_seconds": fx["retry_after_seconds"],
                    "expected_fault": expected,
                    "detected_fault": result["fault_code"],
                    "attempt": 1 + (n % 3),
                    "latency_ms": 30000 if fx["http_status"] == 504 else rng.randrange(80, 2400),
                    "delivered_at": occurred,
                }
            )

        # ---- Integration events
        primary_tid = tenants_by_profile[pid][0]["id"]
        for n, (cat, sev, status, title, detail, ref_type, ref_id) in enumerate(EVENT_PLAN[pid], start=1):
            rows["events"].append(
                {
                    "id": f"evt-{short}-{n:02d}",
                    "tenant_id": primary_tid,
                    "profile_id": pid,
                    "occurred_at": _ts(-11 * n - 10 * p_index),
                    "category": cat,
                    "severity": sev,
                    "status": status,
                    "title": title,
                    "detail": detail,
                    "ref_type": ref_type,
                    "ref_id": ref_id,
                }
            )
    return rows


def seed_database(reset: bool = False) -> dict[str, Any]:
    """Create tables and load the deterministic synthetic dataset.

    With ``reset=False`` an already-seeded database is left untouched.
    """
    settings = get_settings()
    init_db(reset=reset)
    with session_scope() as session:
        if not reset and session.scalar(select(CustomerTenant.id).limit(1)) is not None:
            return {"ok": True, "seed": settings.seed, "seeded": False, "counts": _public_counts(session)}
        if not reset:
            # Partial state (e.g. receipts without tenants): start clean.
            for model in (IssuedDraft, DraftApproval, AuditReceipt, IntegrationEvent, WebhookDelivery, ScimSyncRun, SamlDiagnostic, HrisUser, CustomerTenant):
                session.query(model).delete()
            session.flush()

        rows = _build(settings.seed)
        session.add_all(CustomerTenant(**r) for r in rows["tenants"])
        session.flush()
        session.add_all(HrisUser(**r) for r in rows["users"])
        session.add_all(SamlDiagnostic(**r) for r in rows["saml"])
        session.add_all(ScimSyncRun(**r) for r in rows["scim"])
        session.add_all(WebhookDelivery(**r) for r in rows["webhooks"])
        session.add_all(IntegrationEvent(**r) for r in rows["events"])
        session.flush()

        for i, pid in enumerate(load_profiles()):
            per_profile = {
                "tenants": sum(1 for r in rows["tenants"] if r["profile_id"] == pid),
                "saml_traces": sum(1 for r in rows["saml"] if r["profile_id"] == pid),
                "scim_runs": sum(1 for r in rows["scim"] if r["profile_id"] == pid),
                "webhook_deliveries": sum(1 for r in rows["webhooks"] if r["profile_id"] == pid),
                "integration_events": sum(1 for r in rows["events"] if r["profile_id"] == pid),
            }
            append_receipt(
                session,
                profile_id=pid,
                action_type="seed_baseline",
                actor="system:seed",
                summary=f"Seeded synthetic baseline for {pid} (seed={settings.seed})",
                payload={"profile_id": pid, "seed": settings.seed, "counts": per_profile},
                created_at=_ts(i),
            )
        session.commit()
        return {"ok": True, "seed": settings.seed, "seeded": True, "counts": _public_counts(session)}


def _public_counts(session: Any) -> dict[str, int]:
    counts = table_counts(session)
    return {
        k: counts[k]
        for k in ("customer_tenants", "hris_users", "saml_diagnostics", "scim_sync_runs", "webhook_deliveries", "integration_events", "audit_receipts")
    }


def snapshot_digest() -> dict[str, Any]:
    """SHA-256 over every seeded row, ordered by primary key (determinism proof)."""
    tables = {
        "customer_tenants": CustomerTenant,
        "hris_users": HrisUser,
        "saml_diagnostics": SamlDiagnostic,
        "scim_sync_runs": ScimSyncRun,
        "webhook_deliveries": WebhookDelivery,
        "integration_events": IntegrationEvent,
        "audit_receipts": AuditReceipt,
    }
    out: dict[str, Any] = {}
    with session_scope() as session:
        for name, model in tables.items():
            pk = list(model.__table__.primary_key.columns)[0]
            rows = session.scalars(select(model).order_by(pk)).all()
            cols = [c.name for c in model.__table__.columns]
            dump = [{c: getattr(r, c) for c in cols} for r in rows]
            out[name] = sha256_hex(json.dumps(dump, sort_keys=True, default=str))
        head = session.scalars(select(AuditReceipt).order_by(AuditReceipt.sequence.desc()).limit(1)).first()
        out["receipt_head_hash"] = head.receipt_hash if head else None
    out["dataset"] = sha256_hex(canonical_json(out))
    return out
