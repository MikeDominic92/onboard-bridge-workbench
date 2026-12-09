"""Deterministic SAML 2.0 response inspector.

White-box rules only: every verdict is traceable to a named check. The parser is
the standard library ``xml.etree.ElementTree`` with DTDs and entity declarations
rejected up front, so XXE and entity-expansion payloads never reach expat.
"""

from __future__ import annotations

import base64
import binascii
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

from ..config import DEMO_REFERENCE_TIME
from ..db import sha256_hex
from ..guardrails.policy import scrub_pii, scrub_value

CLOCK_SKEW_TOLERANCE_SECONDS = 300

FAULT_PRIORITY = (
    "INVALID_SIGNATURE_OR_XML",
    "EXPIRED_X509_CERT",
    "ENTITY_ID_MISMATCH",
    "ACS_URL_DRIFT",
    "MISSING_NAME_ID",
    "CLOCK_SKEW_EXCEEDED",
)
SAML_FAULT_CODES = ("VALID",) + FAULT_PRIORITY

SEVERITY = {
    "VALID": "none",
    "INVALID_SIGNATURE_OR_XML": "critical",
    "EXPIRED_X509_CERT": "critical",
    "ENTITY_ID_MISMATCH": "high",
    "ACS_URL_DRIFT": "high",
    "MISSING_NAME_ID": "high",
    "CLOCK_SKEW_EXCEEDED": "medium",
}

BASE_CONFIDENCE = {
    "VALID": 0.97,
    "INVALID_SIGNATURE_OR_XML": 0.98,
    "EXPIRED_X509_CERT": 0.99,
    "ENTITY_ID_MISMATCH": 0.98,
    "ACS_URL_DRIFT": 0.98,
    "MISSING_NAME_ID": 0.99,
    "CLOCK_SKEW_EXCEEDED": 0.97,
}

FAULT_TITLES = {
    "VALID": "Assertion is valid",
    "INVALID_SIGNATURE_OR_XML": "Signature block or XML structure is invalid",
    "EXPIRED_X509_CERT": "IdP X.509 signing certificate has expired",
    "ENTITY_ID_MISMATCH": "Audience or Issuer entity ID does not match configuration",
    "ACS_URL_DRIFT": "Destination or Recipient ACS URL drifted from configuration",
    "MISSING_NAME_ID": "Subject NameID is missing or empty",
    "CLOCK_SKEW_EXCEEDED": "Assertion time window is outside the 300s skew tolerance",
}

REMEDIATION = {
    "VALID": [
        "No action required: signature, certificate, audience, ACS URL, NameID and time window all pass.",
        "Keep the IdP metadata URL pinned so certificate rotations are picked up automatically.",
    ],
    "INVALID_SIGNATURE_OR_XML": [
        "Re-export the SAML response from the IdP without manual edits; copy/paste often truncates XML.",
        "Confirm the assertion (not only the response envelope) is signed with RSA-SHA256.",
        "Re-download IdP metadata and compare the signing certificate fingerprint with the SP configuration.",
        "Never accept documents with DOCTYPE or ENTITY declarations; they are rejected by policy.",
    ],
    "EXPIRED_X509_CERT": [
        "Generate a new SAML signing certificate in the IdP admin console for this application.",
        "Upload the new certificate (or refresh the metadata URL) in the OnboardBridge SP settings.",
        "Activate the new certificate in the IdP, then run a test login with a pilot user.",
        "Set a rotation reminder 30 days before the new NotAfter date.",
    ],
    "ENTITY_ID_MISMATCH": [
        "Compare the IdP app's Audience URI (SP Entity ID) with the value shown in SP settings.",
        "Update the IdP application to use the exact SP Entity ID, including scheme and trailing path.",
        "If the Issuer differs, re-import IdP metadata so the expected IdP Entity ID is current.",
    ],
    "ACS_URL_DRIFT": [
        "Update the Single Sign-On URL / ACS URL in the IdP app to the current SP ACS endpoint.",
        "Check for a recent domain or tenant move that left the legacy ACS URL configured.",
        "Run a test login and confirm Destination and Recipient both match the ACS URL.",
    ],
    "MISSING_NAME_ID": [
        "Map the IdP NameID to the user's work email (format emailAddress).",
        "Confirm the attribute source is populated for every assigned user, including contractors.",
        "Re-test with a user who has never signed in before.",
    ],
    "CLOCK_SKEW_EXCEEDED": [
        "Check NTP synchronisation on the IdP and any on-premises federation proxy.",
        "Confirm the IdP is not caching assertions or replaying a stale response.",
        "Keep the SP tolerance at 300 seconds; widening it weakens replay protection.",
    ],
}

_FORBIDDEN_DECL_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
_CERT_NOT_AFTER_RE = re.compile(
    r"(?:Cert)?NotAfter\s*[:=]\s*\"?(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)"
)


class UnsafeXMLError(ValueError):
    pass


def _local(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1].split(":")[-1]


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso(dt: datetime | None) -> str | None:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def safe_parse_xml(raw_xml: str) -> ET.Element:
    """Parse XML with DTD/entity declarations forbidden (XXE-safe)."""
    if _FORBIDDEN_DECL_RE.search(raw_xml or ""):
        raise UnsafeXMLError("DOCTYPE/ENTITY declarations are not allowed (XXE protection).")
    parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True))
    return ET.fromstring(raw_xml, parser=parser)


def _norm_url(url: str | None) -> str:
    if not url:
        return ""
    u = url.strip()
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*://)([^/]+)(.*)$", u)
    if m:
        u = m.group(1).lower() + m.group(2).lower() + m.group(3)
    return u.rstrip("/")


def _b64_bytes(value: str | None) -> bytes | None:
    if not value:
        return None
    compact = re.sub(r"\s+", "", value)
    try:
        return base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        return None


def _first(root: ET.Element, name: str, within: ET.Element | None = None) -> ET.Element | None:
    for el in (within if within is not None else root).iter():
        if _local(el.tag) == name:
            return el
    return None


def _check(cid: str, label: str, status: str, detail: str) -> dict[str, str]:
    return {"id": cid, "label": label, "status": status, "detail": detail}


def inspect_saml(
    raw_xml: str,
    expected_entity_id: str | None = None,
    expected_acs_url: str | None = None,
    reference_time: str | None = None,
    expected_idp_issuer: str | None = None,
    trace_id: str | None = None,
) -> dict[str, Any]:
    raw_xml = raw_xml or ""
    ref_dt = parse_iso(reference_time) or parse_iso(DEMO_REFERENCE_TIME)
    assert ref_dt is not None
    scrubbed_xml, report = scrub_pii(raw_xml)
    redaction_report = {**report, "scrubbed_xml": scrubbed_xml}
    evidence_id = "EV-SAML-" + sha256_hex(raw_xml)[:10].upper()

    faults: list[str] = []
    checks: list[dict[str, str]] = []
    extracted: dict[str, Any] = {
        "issuer": None,
        "audience": None,
        "destination": None,
        "recipient": None,
        "name_id": None,
        "name_id_format": None,
        "issue_instant": None,
        "not_before": None,
        "not_on_or_after": None,
        "signature_present": False,
        "signature_algorithm": None,
        "cert_not_after": None,
        "clock_skew_seconds": None,
    }

    root: ET.Element | None = None
    parse_error: str | None = None
    try:
        root = safe_parse_xml(raw_xml)
    except UnsafeXMLError as exc:
        parse_error = str(exc)
    except ET.ParseError as exc:
        parse_error = f"XML is not well-formed: {exc}"

    if root is None:
        checks.append(_check("xml_well_formed", "XML well-formed and DTD-free", "fail", parse_error or "Empty input"))
        for cid, label in (
            ("signature", "Signature block present and decodable"),
            ("certificate", "Signing certificate within validity"),
            ("entity_id", "Audience and Issuer match configuration"),
            ("acs_url", "Destination and Recipient match ACS URL"),
            ("name_id", "Subject NameID present"),
            ("clock_skew", "Time window within 300s tolerance"),
        ):
            checks.append(_check(cid, label, "skip", "Skipped: XML could not be parsed safely."))
        faults.append("INVALID_SIGNATURE_OR_XML")
    else:
        checks.append(_check("xml_well_formed", "XML well-formed and DTD-free", "pass", "Parsed with DTD/XXE disabled."))
        assertion = _first(root, "Assertion")
        scope = assertion if assertion is not None else root

        issuer_el = _first(root, "Issuer", scope)
        if issuer_el is None:
            issuer_el = _first(root, "Issuer")
        audience_el = _first(root, "Audience", scope)
        name_el = _first(root, "NameID", scope)
        scd_el = _first(root, "SubjectConfirmationData", scope)
        cond_el = _first(root, "Conditions", scope)
        sig_el = _first(root, "Signature")

        extracted["issuer"] = (issuer_el.text or "").strip() if issuer_el is not None else None
        extracted["audience"] = (audience_el.text or "").strip() if audience_el is not None else None
        extracted["destination"] = root.get("Destination")
        extracted["recipient"] = scd_el.get("Recipient") if scd_el is not None else None
        if name_el is not None:
            extracted["name_id"] = (name_el.text or "").strip()
            extracted["name_id_format"] = name_el.get("Format")
        issue_instant = parse_iso((assertion.get("IssueInstant") if assertion is not None else None) or root.get("IssueInstant"))
        not_before = parse_iso(cond_el.get("NotBefore")) if cond_el is not None else None
        not_after = parse_iso(cond_el.get("NotOnOrAfter")) if cond_el is not None else None
        extracted["issue_instant"] = iso(issue_instant)
        extracted["not_before"] = iso(not_before)
        extracted["not_on_or_after"] = iso(not_after)

        # -- signature
        sig_ok = False
        if sig_el is None:
            sig_detail = "No <ds:Signature> element found; unsigned assertions are rejected."
        else:
            extracted["signature_present"] = True
            method = _first(root, "SignatureMethod", sig_el)
            extracted["signature_algorithm"] = method.get("Algorithm") if method is not None else None
            sv = _first(root, "SignatureValue", sig_el)
            dv = _first(root, "DigestValue", sig_el)
            sv_bytes = _b64_bytes(sv.text if sv is not None else None)
            dv_bytes = _b64_bytes(dv.text if dv is not None else None)
            if sv_bytes is None or len(sv_bytes) < 32:
                sig_detail = "SignatureValue is empty or not valid Base64 (tampered or truncated)."
            elif dv_bytes is None or len(dv_bytes) != 32:
                sig_detail = "DigestValue is not a 32-byte SHA-256 digest."
            else:
                sig_ok = True
                sig_detail = "Signature block present; SignatureValue and SHA-256 DigestValue decode cleanly."
        checks.append(_check("signature", "Signature block present and decodable", "pass" if sig_ok else "fail", sig_detail))
        if not sig_ok:
            faults.append("INVALID_SIGNATURE_OR_XML")

        # -- certificate expiry
        cert_dt: datetime | None = None
        cert_el = _first(root, "CertNotAfter")
        if cert_el is not None:
            cert_dt = parse_iso(cert_el.text)
        x509_el = _first(root, "X509Certificate")
        if cert_dt is None and x509_el is not None:
            cert_dt = parse_iso(x509_el.get("NotAfter"))
            if cert_dt is None:
                for child in x509_el.iter():
                    if child.tag is ET.Comment:
                        m = _CERT_NOT_AFTER_RE.search(child.text or "")
                        if m:
                            cert_dt = parse_iso(m.group(1))
                            break
        if cert_dt is None:
            m = _CERT_NOT_AFTER_RE.search(raw_xml)
            if m:
                cert_dt = parse_iso(m.group(1))
        extracted["cert_not_after"] = iso(cert_dt)
        if cert_dt is None:
            checks.append(_check("certificate", "Signing certificate within validity", "warn", "Certificate NotAfter not found; expiry not evaluated."))
        elif cert_dt <= ref_dt:
            days = (ref_dt - cert_dt).days
            checks.append(_check("certificate", "Signing certificate within validity", "fail", f"Certificate expired {iso(cert_dt)} ({days} day(s) before reference time)."))
            faults.append("EXPIRED_X509_CERT")
        else:
            days = (cert_dt - ref_dt).days
            checks.append(_check("certificate", "Signing certificate within validity", "warn" if days < 30 else "pass", f"Certificate valid until {iso(cert_dt)} ({days} day(s) remaining)."))

        # -- entity IDs
        entity_problems: list[str] = []
        if expected_entity_id:
            if _norm_url(extracted["audience"]) != _norm_url(expected_entity_id):
                entity_problems.append(f"Audience '{extracted['audience']}' != expected SP '{expected_entity_id}'")
        if expected_idp_issuer:
            if _norm_url(extracted["issuer"]) != _norm_url(expected_idp_issuer):
                entity_problems.append(f"Issuer '{extracted['issuer']}' != expected IdP '{expected_idp_issuer}'")
        if not expected_entity_id and not expected_idp_issuer:
            checks.append(_check("entity_id", "Audience and Issuer match configuration", "skip", "No expected entity IDs supplied."))
        elif entity_problems:
            checks.append(_check("entity_id", "Audience and Issuer match configuration", "fail", "; ".join(entity_problems)))
            faults.append("ENTITY_ID_MISMATCH")
        else:
            checks.append(_check("entity_id", "Audience and Issuer match configuration", "pass", "Audience and Issuer match."))

        # -- ACS URL
        if expected_acs_url:
            acs_problems = []
            for key in ("destination", "recipient"):
                val = extracted[key]
                if val and _norm_url(val) != _norm_url(expected_acs_url):
                    acs_problems.append(f"{key.title()} '{val}' != expected '{expected_acs_url}'")
            if not extracted["destination"] and not extracted["recipient"]:
                acs_problems.append("Neither Destination nor Recipient is present")
            if acs_problems:
                checks.append(_check("acs_url", "Destination and Recipient match ACS URL", "fail", "; ".join(acs_problems)))
                faults.append("ACS_URL_DRIFT")
            else:
                checks.append(_check("acs_url", "Destination and Recipient match ACS URL", "pass", "Destination and Recipient match the ACS URL."))
        else:
            checks.append(_check("acs_url", "Destination and Recipient match ACS URL", "skip", "No expected ACS URL supplied."))

        # -- NameID
        if extracted["name_id"]:
            checks.append(_check("name_id", "Subject NameID present", "pass", f"NameID present ({extracted['name_id_format'] or 'unspecified format'})."))
        else:
            checks.append(_check("name_id", "Subject NameID present", "fail", "Subject has no NameID value; the SP cannot identify the user."))
            faults.append("MISSING_NAME_ID")

        # -- clock skew
        deviations = []
        if issue_instant:
            deviations.append(abs((issue_instant - ref_dt).total_seconds()))
        if not_before and ref_dt < not_before:
            deviations.append((not_before - ref_dt).total_seconds())
        if not_after and ref_dt >= not_after:
            deviations.append((ref_dt - not_after).total_seconds())
        skew = int(max(deviations)) if deviations else 0
        extracted["clock_skew_seconds"] = skew
        if not deviations:
            checks.append(_check("clock_skew", "Time window within 300s tolerance", "warn", "No IssueInstant or Conditions window found."))
        elif skew > CLOCK_SKEW_TOLERANCE_SECONDS:
            checks.append(_check("clock_skew", "Time window within 300s tolerance", "fail", f"Skew of {skew}s exceeds the {CLOCK_SKEW_TOLERANCE_SECONDS}s tolerance."))
            faults.append("CLOCK_SKEW_EXCEEDED")
        else:
            checks.append(_check("clock_skew", "Time window within 300s tolerance", "pass", f"Skew of {skew}s is within tolerance."))

    unique_faults = [f for f in FAULT_PRIORITY if f in faults]
    primary = unique_faults[0] if unique_faults else "VALID"
    confidence = BASE_CONFIDENCE[primary]
    if len(unique_faults) > 1:
        confidence = max(0.80, round(confidence - 0.05 * (len(unique_faults) - 1), 2))

    return {
        "trace_id": trace_id,
        "valid": primary == "VALID",
        "primary_fault": primary,
        "fault_title": FAULT_TITLES[primary],
        "all_faults": unique_faults,
        "severity": SEVERITY[primary],
        "confidence": confidence,
        "reference_time": iso(ref_dt),
        "redaction_report": redaction_report,
        "extracted": scrub_value(extracted),
        "checks": [{**c, "detail": scrub_pii(c["detail"])[0]} for c in checks],
        "remediation_steps": REMEDIATION[primary],
        "evidence_id": evidence_id,
    }
