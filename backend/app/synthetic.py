"""Synthetic fixture builders shared by the seed and the golden eval builder.

All hosts and emails use RFC 2606 reserved domains. Cryptographic-looking values
(signatures, digests, certificates) are deterministic SHA-256 derived filler, not
real key material.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any

from .services.webhook_replay import compute_signature

SP_BASE = "https://app.onboardbridge.invalid"


def b64_filler(seed: str, n_bytes: int) -> str:
    out = b""
    counter = 0
    while len(out) < n_bytes:
        out += hashlib.sha256(f"{seed}:{counter}".encode()).digest()
        counter += 1
    return base64.b64encode(out[:n_bytes]).decode()


def iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_z(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def tenant_endpoints(tenant_id: str, domain: str) -> dict[str, str]:
    return {
        "sp_entity_id": f"{SP_BASE}/saml/sp/{tenant_id}",
        "acs_url": f"{SP_BASE}/sso/saml/acs/{tenant_id}",
        "idp_entity_id": f"https://sso.{domain}/saml/metadata",
        "webhook_url": f"https://hooks.{domain}/onboardbridge/events",
    }


def build_saml_response(
    *,
    trace_key: str,
    tenant_id: str,
    domain: str,
    name_id: str | None,
    fault: str = "VALID",
    reference_time: str = "2026-12-07T15:00:00Z",
    issue_offset_seconds: int = -45,
    variant: str = "default",
    prefix: str = "saml",
    cert_style: str = "element",
    extra_attributes: dict[str, str] | None = None,
    department: str = "People Operations",
) -> str:
    """Build a deterministic SAML 2.0 Response containing exactly one fault."""
    ep = tenant_endpoints(tenant_id, domain)
    ref = parse_z(reference_time)
    issuer = ep["idp_entity_id"]
    audience = ep["sp_entity_id"]
    destination = ep["acs_url"]
    recipient = ep["acs_url"]
    cert_not_after = ref + timedelta(days=210)
    offset = issue_offset_seconds

    if fault == "EXPIRED_X509_CERT":
        cert_not_after = ref - timedelta(days=7 if variant == "default" else 1)
    elif fault == "ENTITY_ID_MISMATCH":
        if variant == "issuer":
            issuer = f"https://sso-legacy.{domain}/saml/metadata"
        else:
            audience = f"{SP_BASE}/saml/sp/{tenant_id}-sandbox"
    elif fault == "ACS_URL_DRIFT":
        legacy = f"https://legacy-app.onboardbridge.invalid/saml/consume/{tenant_id}"
        if variant == "recipient":
            recipient = legacy
        else:
            destination = legacy
            recipient = legacy
    elif fault == "CLOCK_SKEW_EXCEEDED":
        offset = 540 if variant == "default" else -960

    issue = ref + timedelta(seconds=offset)
    not_before = issue - timedelta(seconds=60)
    not_after = issue + timedelta(seconds=300)
    resp_id = "_resp-" + hashlib.sha256(f"{trace_key}:resp".encode()).hexdigest()[:24]
    assert_id = "_assert-" + hashlib.sha256(f"{trace_key}:assert".encode()).hexdigest()[:24]
    digest = b64_filler(f"{trace_key}:digest", 32)
    sig_value = b64_filler(f"{trace_key}:sig", 128)
    cert_body = b64_filler(f"{tenant_id}:cert", 96)
    if fault == "INVALID_SIGNATURE_OR_XML" and variant == "tampered":
        sig_value = "!!tampered-signature-value!!"

    p = prefix
    cert_attr = f' NotAfter="{iso_z(cert_not_after)}"' if cert_style == "attribute" else ""
    cert_comment = f"<!-- NotAfter: {iso_z(cert_not_after)} -->" if cert_style == "comment" else ""
    cert_elem = f"<ob:CertNotAfter>{iso_z(cert_not_after)}</ob:CertNotAfter>" if cert_style == "element" else ""

    signature = ""
    if not (fault == "INVALID_SIGNATURE_OR_XML" and variant == "unsigned"):
        signature = (
            "    <ds:Signature>\n"
            "      <ds:SignedInfo>\n"
            '        <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>\n'
            '        <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>\n'
            f'        <ds:Reference URI="#{assert_id}">\n'
            '          <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>\n'
            f"          <ds:DigestValue>{digest}</ds:DigestValue>\n"
            "        </ds:Reference>\n"
            "      </ds:SignedInfo>\n"
            f"      <ds:SignatureValue>{sig_value}</ds:SignatureValue>\n"
            "      <ds:KeyInfo>\n"
            "        <ds:X509Data>\n"
            f"          <ds:X509Certificate{cert_attr}>{cert_comment}{cert_body}</ds:X509Certificate>\n"
            f"          {cert_elem}\n"
            "        </ds:X509Data>\n"
            "      </ds:KeyInfo>\n"
            "    </ds:Signature>\n"
        )

    if fault == "MISSING_NAME_ID":
        name_xml = f'      <{p}:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"/>\n' if variant == "empty" else ""
    else:
        name_xml = f'      <{p}:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{name_id}</{p}:NameID>\n'

    attrs = {"department": department}
    if name_id and fault != "MISSING_NAME_ID":
        attrs["email"] = name_id
    attrs.update(extra_attributes or {})
    attr_xml = "".join(
        f'      <{p}:Attribute Name="{k}"><{p}:AttributeValue>{v}</{p}:AttributeValue></{p}:Attribute>\n'
        for k, v in attrs.items()
    )

    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:{p}="urn:oasis:names:tc:SAML:2.0:assertion" '
        'xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:ob="urn:onboardbridge:synthetic" '
        f'ID="{resp_id}" Version="2.0" IssueInstant="{iso_z(issue)}" Destination="{destination}">\n'
        f"  <{p}:Issuer>{issuer}</{p}:Issuer>\n"
        '  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>\n'
        f'  <{p}:Assertion ID="{assert_id}" Version="2.0" IssueInstant="{iso_z(issue)}">\n'
        f"    <{p}:Issuer>{issuer}</{p}:Issuer>\n"
        f"{signature}"
        f"    <{p}:Subject>\n"
        f"{name_xml}"
        f'      <{p}:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">\n'
        f'        <{p}:SubjectConfirmationData NotOnOrAfter="{iso_z(not_after)}" Recipient="{recipient}"/>\n'
        f"      </{p}:SubjectConfirmation>\n"
        f"    </{p}:Subject>\n"
        f'    <{p}:Conditions NotBefore="{iso_z(not_before)}" NotOnOrAfter="{iso_z(not_after)}">\n'
        f"      <{p}:AudienceRestriction><{p}:Audience>{audience}</{p}:Audience></{p}:AudienceRestriction>\n"
        f"    </{p}:Conditions>\n"
        f'    <{p}:AuthnStatement AuthnInstant="{iso_z(issue)}" SessionIndex="{assert_id}">\n'
        f"      <{p}:AuthnContext><{p}:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</{p}:AuthnContextClassRef></{p}:AuthnContext>\n"
        f"    </{p}:AuthnStatement>\n"
        f"    <{p}:AttributeStatement>\n"
        f"{attr_xml}"
        f"    </{p}:AttributeStatement>\n"
        f"  </{p}:Assertion>\n"
        "</samlp:Response>\n"
    )

    if fault == "INVALID_SIGNATURE_OR_XML":
        if variant == "truncated":
            xml = xml[: int(len(xml) * 0.62)]
        elif variant == "doctype":
            xml = xml.replace(
                '<?xml version="1.0" encoding="UTF-8"?>\n',
                '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE samlp:Response [<!ENTITY probe SYSTEM "file:///etc/hostname">]>\n',
            )
    return xml


def scim_snapshot(roster: list[dict[str, Any]], fault: str, affected: int = 1, tenant_slug: str = "tenant") -> dict[str, Any]:
    """Build an HRIS roster + SCIM /Users + /Groups snapshot with one injected fault."""
    roster = [dict(u, groups=list(u.get("groups", []))) for u in roster]
    n = len(roster)
    idx = max(0, min(affected, n - 1))

    users = []
    for u in roster:
        sid = "scim-u-" + hashlib.sha256(f"{tenant_slug}:{u['employee_id']}".encode()).hexdigest()[:10]
        users.append(
            {
                "id": sid,
                "externalId": u["employee_id"],
                "userName": u["email"],
                "displayName": u.get("display_name", ""),
                "active": u.get("status", "active") == "active",
                "department": u.get("department", ""),
                "manager": u.get("manager_id", ""),
            }
        )

    def groups_for(uset: list[dict[str, Any]], rset: list[dict[str, Any]]) -> list[dict[str, Any]]:
        by_name: dict[str, list[str]] = {}
        for su, ru in zip(uset, rset):
            if not su["active"]:
                continue
            for g in ru.get("groups", []):
                by_name.setdefault(g, []).append(su["id"])
        return [
            {"id": "scim-g-" + hashlib.sha256(f"{tenant_slug}:{g}".encode()).hexdigest()[:10], "displayName": g, "members": [{"value": m} for m in sorted(ms)]}
            for g, ms in sorted(by_name.items())
        ]

    groups = groups_for(users, roster)

    if fault == "SCIM_409_DUPLICATE_EXTERNAL_ID":
        target = roster[idx]
        local, dom = target["email"].split("@", 1)
        users.append(
            {
                "id": "scim-u-" + hashlib.sha256(f"{tenant_slug}:{target['employee_id']}:dup".encode()).hexdigest()[:10],
                "externalId": target["employee_id"],
                "userName": f"{local}.rehire@{dom}",
                "displayName": target.get("display_name", "") + " (rehire)",
                "active": True,
                "department": target.get("department", ""),
                "manager": target.get("manager_id", ""),
            }
        )
    elif fault == "MISSING_DEPARTMENT":
        roster[idx]["department"] = ""
    elif fault == "MISSING_MANAGER_ID":
        roster[idx]["manager_id"] = ""
    elif fault == "ORPHANED_DEPROVISIONED_USER":
        roster[idx]["status"] = "terminated"
        roster[idx]["termination_date"] = "2026-11-30"
    elif fault == "GROUP_MEMBERSHIP_DRIFT":
        roster[idx]["groups"].append("Compliance Champions")

    return {"hris_roster": roster, "scim_users": users, "scim_groups": groups}


def webhook_fixture(
    *,
    fault: str,
    payload: dict[str, Any],
    secret: str,
    target_url: str,
) -> dict[str, Any]:
    """Return a delivery record (status, signature, scopes) for the given fault."""
    good_sig = compute_signature(secret, payload)
    rec: dict[str, Any] = {
        "payload": payload,
        "target_url": target_url,
        "signing_secret": secret,
        "received_signature": good_sig,
        "oauth_scope_required": "",
        "oauth_scope_granted": "",
        "retry_after_seconds": 0,
    }
    if fault == "HMAC_SIGNATURE_MISMATCH":
        rec["http_status"] = 401
        rec["received_signature"] = compute_signature(secret + "_previous", payload)
    elif fault == "OAUTH_SCOPE_MISMATCH":
        rec["http_status"] = 403
        rec["oauth_scope_required"] = "mailbox:read conversations:write"
        rec["oauth_scope_granted"] = "mailbox:read"
    elif fault == "AUTH_TOKEN_REJECTED":
        rec["http_status"] = 401
    elif fault == "RATE_LIMIT_429_BACKOFF":
        rec["http_status"] = 429
        rec["retry_after_seconds"] = 30
    elif fault == "BAD_PAYLOAD_400":
        rec["http_status"] = 400
    elif fault == "UPSTREAM_GATEWAY_502":
        rec["http_status"] = 502
    elif fault == "UPSTREAM_GATEWAY_504":
        rec["http_status"] = 504
    else:
        rec["http_status"] = 200
    return rec
