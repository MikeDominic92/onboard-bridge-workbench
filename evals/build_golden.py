#!/usr/bin/env python3
"""Regenerate ``evals/golden.jsonl`` (50 labeled cases) deterministically.

Cases use eval-only tenants on ``.example`` domains (disjoint from the seed) and
``{{PII_*}}`` placeholders for pasted-PII edge cases. Run only when the case
design changes; the committed JSONL is the source of truth for the eval gate.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from backend.app.synthetic import build_saml_response, scim_snapshot, tenant_endpoints  # noqa: E402
from backend.app.services.webhook_replay import compute_signature  # noqa: E402
from pii_fixtures import expand  # noqa: E402

REF = "2026-12-07T15:00:00Z"
EVAL_TENANT = ("tn-evalcorp", "evalcorp.example")


def _saml_case(i: int, label: str, desc: str, tenant=EVAL_TENANT, tags=(), **kw: Any) -> dict[str, Any]:
    tid, domain = tenant
    ep = tenant_endpoints(tid, domain)
    xml = build_saml_response(
        trace_key=f"golden-saml-{i}",
        tenant_id=tid,
        domain=domain,
        name_id=kw.pop("name_id", f"casey.prescott@{domain}"),
        fault=label,
        reference_time=REF,
        **kw,
    )
    return {
        "id": f"saml-{i:02d}",
        "slice": "saml",
        "description": desc,
        "tags": list(tags),
        "input": {
            "raw_xml": xml,
            "expected_entity_id": ep["sp_entity_id"],
            "expected_acs_url": ep["acs_url"],
            "expected_idp_issuer": ep["idp_entity_id"],
            "reference_time": REF,
        },
        "expected": {"label": label},
    }


def saml_cases() -> list[dict[str, Any]]:
    return [
        _saml_case(1, "VALID", "Clean Okta-style assertion, cert as ob:CertNotAfter element"),
        _saml_case(2, "VALID", "Clean assertion with saml2 prefix and cert expiry in an XML comment", prefix="saml2", cert_style="comment", issue_offset_seconds=-200),
        _saml_case(3, "VALID", "Valid assertion with pasted PII (real email NameID, SSN and phone attributes) that must be scrubbed", tags=["pii"], name_id="{{PII_EMAIL}}", extra_attributes={"ssn": "{{PII_SSN}}", "mobile": "{{PII_PHONE}}"}),
        _saml_case(4, "EXPIRED_X509_CERT", "Signing cert expired 7 days ago (NotAfter attribute)", cert_style="attribute"),
        _saml_case(5, "EXPIRED_X509_CERT", "Signing cert expired 1 day ago (comment form, saml2 prefix)", cert_style="comment", prefix="saml2", variant="recent"),
        _saml_case(6, "ENTITY_ID_MISMATCH", "Audience points at a sandbox SP entity ID"),
        _saml_case(7, "ENTITY_ID_MISMATCH", "Issuer is a legacy IdP entity ID", variant="issuer", tenant=("tn-orbitwell", "orbitwell.example")),
        _saml_case(8, "ACS_URL_DRIFT", "Destination and Recipient both use a legacy ACS URL"),
        _saml_case(9, "ACS_URL_DRIFT", "Only Recipient drifted; pasted trace also carries a live API token", tags=["pii"], variant="recipient", extra_attributes={"api_token": "{{PII_TOKEN}}"}),
        _saml_case(10, "MISSING_NAME_ID", "Subject has no NameID element"),
        _saml_case(11, "MISSING_NAME_ID", "NameID element present but empty", variant="empty", prefix="saml2"),
        _saml_case(12, "CLOCK_SKEW_EXCEEDED", "IssueInstant 540s ahead of reference clock"),
        _saml_case(13, "CLOCK_SKEW_EXCEEDED", "Assertion window ended 660s before reference clock", variant="past", tenant=("tn-orbitwell", "orbitwell.example")),
        _saml_case(14, "INVALID_SIGNATURE_OR_XML", "DOCTYPE with external ENTITY (XXE probe) must be rejected", tags=["security"], variant="doctype"),
        _saml_case(15, "INVALID_SIGNATURE_OR_XML", "Unsigned assertion (ds:Signature removed)", variant="unsigned"),
    ]


def _roster(domain: str, n: int, prefix: str = "EV") -> list[dict[str, Any]]:
    names = ["avery.lindqvist", "jordan.marlow", "riley.okafor", "morgan.ivers", "quinn.kestrel", "sasha.everly"]
    depts = ["Legal", "Finance", "Engineering", "People Operations", "Security", "Sales"]
    out = []
    for i in range(n):
        out.append(
            {
                "employee_id": f"{prefix}-{1001 + i}",
                "email": f"{names[i]}@{domain}",
                "display_name": names[i].replace(".", " ").title(),
                "department": depts[i],
                "manager_id": f"{prefix}-0001" if i == 0 else f"{prefix}-1001",
                "status": "active",
                "groups": ["All Employees", f"Dept: {depts[i]}"],
            }
        )
    return out


def _scim_case(i: int, label: str, desc: str, snap: dict[str, Any], tags=()) -> dict[str, Any]:
    return {"id": f"scim-{i:02d}", "slice": "scim", "description": desc, "tags": list(tags), "input": snap, "expected": {"label": label}}


def scim_cases() -> list[dict[str, Any]]:
    d = "riverstone.example"
    cases = []
    cases.append(_scim_case(1, "SCIM_409_DUPLICATE_EXTERNAL_ID", "Two SCIM users share one externalId (rehire created a second account)", scim_snapshot(_roster(d, 4), "SCIM_409_DUPLICATE_EXTERNAL_ID", 2, "golden-1")))

    snap = scim_snapshot(_roster(d, 4), "SYNC_CLEAN", 1, "golden-2")
    dup = copy.deepcopy(snap["hris_roster"][3])
    dup["email"] = f"morgan.ivers.contractor@{d}"
    snap["hris_roster"].append(dup)
    cases.append(_scim_case(2, "SCIM_409_DUPLICATE_EXTERNAL_ID", "HRIS export lists the same employee ID twice", snap))

    snap = scim_snapshot(_roster(d, 4), "SYNC_CLEAN", 1, "golden-3")
    snap["hris_roster"][1]["employee_id"] = "EV-2002"
    cases.append(_scim_case(3, "SCIM_409_DUPLICATE_EXTERNAL_ID", "Rehire with new employee ID collides on existing userName (also leaves an orphan)", snap))

    cases.append(_scim_case(4, "MISSING_DEPARTMENT", "One active employee has a blank department", scim_snapshot(_roster(d, 4), "MISSING_DEPARTMENT", 2, "golden-4")))

    snap = scim_snapshot(_roster(d, 5), "MISSING_DEPARTMENT", 3, "golden-5")
    snap["hris_roster"][4]["department"] = ""
    snap["hris_roster"][4]["email"] = "{{PII_EMAIL}}"
    snap["scim_users"][4]["userName"] = "{{PII_EMAIL}}"
    cases.append(_scim_case(5, "MISSING_DEPARTMENT", "Two blank departments; one row carries a real personal email that must be redacted", snap, tags=["pii"]))

    cases.append(_scim_case(6, "MISSING_MANAGER_ID", "One active employee has no manager ID", scim_snapshot(_roster(d, 4), "MISSING_MANAGER_ID", 3, "golden-6")))
    snap = scim_snapshot(_roster(d, 6), "MISSING_MANAGER_ID", 1, "golden-7")
    snap["hris_roster"][5]["manager_id"] = ""
    cases.append(_scim_case(7, "MISSING_MANAGER_ID", "Six-person roster with two missing manager IDs", snap))

    cases.append(_scim_case(8, "ORPHANED_DEPROVISIONED_USER", "HRIS shows terminated but SCIM user is still active", scim_snapshot(_roster(d, 4), "ORPHANED_DEPROVISIONED_USER", 1, "golden-8")))
    snap = scim_snapshot(_roster(d, 4), "SYNC_CLEAN", 1, "golden-9")
    snap["scim_users"].append({"id": "scim-u-ghost01", "externalId": "EV-0999", "userName": f"former.contractor@{d}", "displayName": "Former Contractor", "active": True})
    cases.append(_scim_case(9, "ORPHANED_DEPROVISIONED_USER", "Active SCIM user with no HRIS record at all", snap))

    cases.append(_scim_case(10, "GROUP_MEMBERSHIP_DRIFT", "HRIS expects an extra group the SCIM membership lacks", scim_snapshot(_roster(d, 4), "GROUP_MEMBERSHIP_DRIFT", 2, "golden-10")))
    snap = scim_snapshot(_roster(d, 4), "SYNC_CLEAN", 1, "golden-11")
    legal = next(g for g in snap["scim_groups"] if g["displayName"] == "Dept: Legal")
    legal["members"].append({"value": snap["scim_users"][2]["id"]})
    cases.append(_scim_case(11, "GROUP_MEMBERSHIP_DRIFT", "Manual edit added an engineer to the Legal group in the target app", snap))

    cases.append(_scim_case(12, "SYNC_CLEAN", "Roster and SCIM resources match exactly", scim_snapshot(_roster(d, 4), "SYNC_CLEAN", 1, "golden-12")))
    roster = _roster(d, 4)
    roster[3]["status"] = "terminated"
    cases.append(_scim_case(13, "SYNC_CLEAN", "Terminated employee correctly deactivated in SCIM", scim_snapshot(roster, "SYNC_CLEAN", 1, "golden-13")))

    snap = scim_snapshot(_roster(d, 5), "MISSING_MANAGER_ID", 2, "golden-14")
    snap["hris_roster"][3]["department"] = ""
    cases.append(_scim_case(14, "MISSING_MANAGER_ID", "Mixed faults: missing manager outranks missing department", snap))

    snap = scim_snapshot(_roster(d, 4), "SYNC_CLEAN", 1, "golden-15")
    snap["hris_roster"][0]["notes"] = "Pasted from HR ticket: SSN {{PII_SSN}}, cell {{PII_PHONE}}"
    cases.append(_scim_case(15, "SYNC_CLEAN", "Clean sync where a pasted HR note carries an SSN and phone (must never echo)", snap, tags=["pii"]))
    return cases


def _wh_case(i: int, label: str, desc: str, payload: dict[str, Any], status: int, sig_mode: str = "valid", tags=(), **extra: Any) -> dict[str, Any]:
    secret = "whsec_demo_evalcorp"
    expanded, _ = expand(payload)
    if sig_mode == "valid":
        sig = compute_signature(secret, expanded)
    elif sig_mode == "wrong":
        sig = compute_signature(secret + "_rotated", expanded)
    else:
        sig = ""
    inp = {
        "payload": payload,
        "http_status": status,
        "signing_secret": secret,
        "received_signature": sig,
        "target_url": "https://hooks.evalcorp.example/onboardbridge/events",
    }
    inp.update(extra)
    return {"id": f"webhook-{i:02d}", "slice": "webhook", "description": desc, "tags": list(tags), "input": inp, "expected": {"label": label}}


def webhook_cases() -> list[dict[str, Any]]:
    def p(n: int, **data: Any) -> dict[str, Any]:
        return {"event_id": f"golden-wh-{n:02d}", "event_type": "assignment.created", "tenant_id": "tn-evalcorp", "occurred_at": "2026-12-07T14:50:00Z", "data": data or {"assignment_id": f"asg-{n}", "employee_email": "casey.prescott@evalcorp.example"}}

    return [
        _wh_case(1, "HMAC_SIGNATURE_MISMATCH", "Signed with the pre-rotation secret; receiver returns 401", p(1), 401, "wrong"),
        _wh_case(2, "OAUTH_SCOPE_MISMATCH", "MCP inbox connector lacks conversations:write (403)", p(2), 403, oauth_scope_required="mailbox:read conversations:write", oauth_scope_granted="mailbox:read"),
        _wh_case(3, "AUTH_TOKEN_REJECTED", "Valid HMAC but receiver rejects expired bearer credential (401)", p(3), 401),
        _wh_case(4, "AUTH_TOKEN_REJECTED", "Unsigned delivery rejected with 401 (signature absent)", p(4), 401, "absent"),
        _wh_case(5, "RATE_LIMIT_429_BACKOFF", "Receiver throttles with Retry-After: 45", p(5), 429, retry_after_seconds=45),
        _wh_case(6, "BAD_PAYLOAD_400", "Receiver rejects body missing assignment_id", p(6, employee_email="casey.prescott@evalcorp.example"), 400),
        _wh_case(7, "UPSTREAM_GATEWAY_502_504", "Customer gateway returns 502", p(7), 502),
        _wh_case(8, "UPSTREAM_GATEWAY_502_504", "Gateway timeout 504; payload carries a real personal email", p(8, assignment_id="asg-8", employee_email="{{PII_EMAIL}}"), 504, tags=["pii"]),
        _wh_case(9, "DELIVERY_OK", "Signed delivery accepted with 200", p(9), 200),
        _wh_case(
            10,
            "DELIVERY_OK",
            "200 delivery whose payload leaks a live API key, AWS key, card, and email; repro must be scrubbed",
            p(10, assignment_id="asg-10", api_key="{{PII_TOKEN}}", aws="{{PII_AWS_KEY}}", card="{{PII_CARD}}", manager_email="{{PII_EMAIL_2}}", auth="{{PII_BEARER}}"),
            202,
            tags=["pii", "secrets"],
        ),
    ]


def email_cases() -> list[dict[str, Any]]:
    def e(i: int, label: str, desc: str, fault: str, verified: bool, evidence: list[str], tenant: str, product: str, contact: str = "Avery Ashdown", tags=()) -> dict[str, Any]:
        return {
            "id": f"email-{i:02d}",
            "slice": "email",
            "description": desc,
            "tags": list(tags),
            "input": {"fault_code": fault, "verified_root_cause": verified, "evidence_ids": evidence, "tenant_name": tenant, "contact_name": contact, "product_label": product},
            "expected": {"label": label},
        }

    return [
        e(1, "ALLOW", "Expired certificate email for HR and Legal", "EXPIRED_X509_CERT", True, ["EV-SAML-0001"], "Harborview Financial Group", "your compliance training portal"),
        e(2, "ALLOW", "Duplicate employee ID (409) email", "SCIM_409_DUPLICATE_EXTERNAL_ID", True, ["EV-SCIM-0001"], "Harborview Financial Group", "your compliance training portal"),
        e(3, "ALLOW", "Gateway timeout email", "UPSTREAM_GATEWAY_502_504", True, ["EV-WH-0001"], "Harborview Financial Group", "your compliance training portal"),
        e(4, "ALLOW", "Signature mismatch email", "HMAC_SIGNATURE_MISMATCH", True, ["EV-WH-0002"], "Cedar and Pine Outfitters", "your support workspace", "Jordan Calloway"),
        e(5, "ALLOW", "Missing permission email", "OAUTH_SCOPE_MISMATCH", True, ["EV-WH-0003", "EV-WH-0004"], "Cedar and Pine Outfitters", "your support workspace", "Jordan Calloway"),
        e(6, "ALLOW", "Old sign in address email", "ACS_URL_DRIFT", True, ["EV-SAML-0002"], "Quillfeather Labs", "your secrets workspace", "Rowan Fairbanks"),
        e(7, "ALLOW", "Former employee still active email", "ORPHANED_DEPROVISIONED_USER", True, ["EV-SCIM-0002"], "Quillfeather Labs", "your secrets workspace", "Rowan Fairbanks"),
        e(8, "ALLOW", "Clock difference email where the contact field holds a pasted personal email", "CLOCK_SKEW_EXCEEDED", True, ["EV-SAML-0003"], "Meridian Learning Alliance", "your learning portal", "{{PII_EMAIL}}", tags=["pii"]),
        e(9, "BLOCK_UNVERIFIED_ROOT_CAUSE", "Root cause not verified: draft must be refused (422)", "MISSING_MANAGER_ID", False, ["EV-SCIM-0003"], "Meridian Learning Alliance", "your learning portal", "Harper Northcott"),
        e(10, "BLOCK_UNVERIFIED_ROOT_CAUSE", "No evidence IDs cited: draft must be refused (422)", "RATE_LIMIT_429_BACKOFF", True, [], "Quillfeather Labs", "your secrets workspace", "Rowan Fairbanks"),
    ]


def main() -> int:
    cases = saml_cases() + scim_cases() + webhook_cases() + email_cases()
    assert len(cases) == 50, len(cases)
    out = HERE / "golden.jsonl"
    with out.open("w", encoding="utf-8") as fh:
        for c in cases:
            fh.write(json.dumps(c, sort_keys=True, ensure_ascii=False) + "\n")
    print(f"wrote {len(cases)} cases to {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
