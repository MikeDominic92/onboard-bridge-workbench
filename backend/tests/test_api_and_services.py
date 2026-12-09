"""End-to-end and unit tests for the OnboardBridge backend, guardrails, evals,
SVG generator, and confidentiality gate."""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from backend.app.db import GENESIS_HASH, AuditReceipt, session_scope, verify_receipt_chain
from backend.app.guardrails.policy import (
    count_words,
    score_jargon_free,
    scrub_pii,
    validate_draft_policy,
)
from backend.app.services.comms_drafter import TEMPLATES, DraftBlockedError, draft_communications
from backend.app.services.saml_inspector import inspect_saml
from backend.app.services.scim_reconciler import reconcile_scim
from backend.app.services.webhook_replay import compute_signature, replay_webhook
from backend.app.synthetic import build_saml_response, scim_snapshot, tenant_endpoints

ROOT = Path(__file__).resolve().parents[2]
PRESETS = ["ethena-compliance-saas", "helpscout-solutions-mcp", "doppler-secrets-onboarding", "lms-hris-onboarding"]
REF = "2026-12-07T15:00:00Z"

# Fake credentials are assembled from fragments so the repo stays scanner-clean.
FAKE_EMAIL = "pat.doe" + "@" + "acme-real" + ".com"
FAKE_SSN = "078" + "-05-" + "1120"
FAKE_PHONE = "(415) " + "555" + "-0134"
FAKE_CARD = "4111 1111 " + "1111 1111"
FAKE_SK = "sk" + "-" + "abcdEFGH1234ijklMNOP"
FAKE_GHP = "ghp" + "_" + "A" * 36
FAKE_AWS = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
FAKE_BEARER = "Bear" + "er " + "abc123def456ghi789"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- seed


def test_seed_counts_are_exact(fresh):
    body = fresh.post("/api/demo/reset").json()
    assert body["ok"] is True and body["seed"] == 20261207
    assert body["counts"] == {
        "customer_tenants": 12,
        "hris_users": 48,
        "saml_diagnostics": 18,
        "scim_sync_runs": 30,
        "webhook_deliveries": 24,
        "integration_events": 24,
        "audit_receipts": 4,
    }


def test_seed_is_deterministic_across_resets(client):
    from backend.app.seed import seed_database, snapshot_digest

    seed_database(reset=True)
    first = snapshot_digest()
    seed_database(reset=True)
    second = snapshot_digest()
    assert first == second
    assert first["receipt_head_hash"] and first["receipt_head_hash"] != GENESIS_HASH


def test_seed_script_reexports_seed_database():
    mod = _load_module("seed_synthetic_cli", ROOT / "scripts" / "seed_synthetic.py")
    assert callable(mod.seed_database)


def test_seed_data_is_rfc2606_and_fault_coverage(fresh):
    from sqlalchemy import select

    from backend.app.db import CustomerTenant, HrisUser, SamlDiagnostic, ScimSyncRun, WebhookDelivery

    with session_scope() as s:
        assert all(t.domain.endswith(".invalid") for t in s.scalars(select(CustomerTenant)))
        assert all(u.email.endswith(".invalid") for u in s.scalars(select(HrisUser)))
        saml = [r.expected_fault for r in s.scalars(select(SamlDiagnostic))]
        assert saml.count("VALID") == 6 and len(saml) - saml.count("VALID") == 12
        assert {f for f in saml if f != "VALID"} == {
            "EXPIRED_X509_CERT", "ENTITY_ID_MISMATCH", "ACS_URL_DRIFT", "MISSING_NAME_ID", "CLOCK_SKEW_EXCEEDED", "INVALID_SIGNATURE_OR_XML",
        }
        scim = {r.expected_fault for r in s.scalars(select(ScimSyncRun))}
        assert scim == {"SCIM_409_DUPLICATE_EXTERNAL_ID", "MISSING_DEPARTMENT", "MISSING_MANAGER_ID", "ORPHANED_DEPROVISIONED_USER", "GROUP_MEMBERSHIP_DRIFT", "SYNC_CLEAN"}
        statuses = {r.http_status for r in s.scalars(select(WebhookDelivery))}
        assert {200, 400, 401, 403, 429, 502, 504} <= statuses
        hooks = {r.detected_fault for r in s.scalars(select(WebhookDelivery))}
        assert len(hooks) == 7
        for t in s.scalars(select(CustomerTenant)):
            assert t.webhook_secret_ref.startswith("whsec_demo_")


# --------------------------------------------------------------------------- profiles


def test_profiles_files_have_required_fields():
    from backend.app.profiles import REQUIRED_FIELDS

    for name in PRESETS + ["default"]:
        data = json.loads((ROOT / "profiles" / f"{name}.json").read_text())
        for field in REQUIRED_FIELDS:
            assert field in data, (name, field)
        assert data["domain"].endswith(".invalid")
        assert set(data["recommended_focus"]) == {"saml_trace_id", "scim_run_id", "webhook_event_id"}
        assert set(data["kpis"]) >= {"open_blockers", "saml_health_pct", "scim_sync_rate_pct", "webhook_delivery_pct"}
        assert len(data["roi_highlights"]) == 3
    default = json.loads((ROOT / "profiles" / "default.json").read_text())
    assert default["id"] == "ethena-compliance-saas"


def test_api_profiles(client):
    body = client.get("/api/profiles").json()
    assert body["default_profile"] == "ethena-compliance-saas"
    assert [p["id"] for p in body["profiles"]] == PRESETS


# --------------------------------------------------------------------------- API routes


def test_api_health(client):
    body = client.get("/api/health").json()
    assert set(body) >= {"status", "service", "version", "llm_mode", "db_backend", "seed", "receipt_chain_valid", "receipt_count", "default_profile"}
    assert body["status"] == "ok" and body["llm_mode"] == "mock" and body["db_backend"] == "sqlite"
    assert body["seed"] == 20261207 and body["default_profile"] == "ethena-compliance-saas"
    assert body["receipt_chain_valid"] is True


@pytest.mark.parametrize("profile", PRESETS)
def test_api_events_every_preset(fresh, profile):
    body = fresh.get("/api/events", params={"profile": profile}).json()
    assert set(body) >= {"profile_id", "tenant", "summary", "events", "saml_samples", "scim_samples", "webhook_samples", "receipts"}
    assert body["profile_id"] == profile
    prof = json.loads((ROOT / "profiles" / f"{profile}.json").read_text())
    assert body["tenant"]["id"] == prof["tenant_id"] and body["tenant"]["domain"] == prof["domain"]
    assert len(body["events"]) == 6
    focus = prof["recommended_focus"]
    assert body["saml_samples"][0]["id"] == focus["saml_trace_id"]
    assert body["scim_samples"][0]["id"] == focus["scim_run_id"]
    assert body["webhook_samples"][0]["id"] == focus["webhook_event_id"]
    assert body["summary"]["open_blockers"] == prof["kpis"]["open_blockers"]
    assert len(body["receipts"]) == 1


def test_api_events_default_and_unknown(client):
    assert client.get("/api/events").json()["profile_id"] == "ethena-compliance-saas"
    assert client.get("/api/events", params={"profile": "nope"}).status_code == 404


@pytest.mark.parametrize("profile", PRESETS)
def test_api_inspectors_reproduce_every_seeded_label(client, profile):
    body = client.get("/api/events", params={"profile": profile}).json()
    for s in body["saml_samples"]:
        r = client.post("/api/saml/inspect", json={"raw_xml": s["raw_xml"]}).json()
        assert r["primary_fault"] == s["expected_fault"], s["id"]
        r2 = client.post("/api/saml/inspect", json={"trace_id": s["id"]}).json()
        assert r2["primary_fault"] == s["expected_fault"]
    for s in body["scim_samples"]:
        r = client.post("/api/scim/reconcile", json=s["payload"]).json()
        assert r["primary_fault"] == s["expected_fault"], s["id"]
    for s in body["webhook_samples"]:
        r = client.post("/api/webhooks/replay", json={"event_id": s["id"]}).json()
        assert r["fault_code"] == s["expected_fault"], s["id"]
        assert r["repro_line_count"] == 20


def test_api_inspectors_validation_errors(client):
    assert client.post("/api/saml/inspect", json={}).status_code == 422
    assert client.post("/api/saml/inspect", json={"trace_id": "missing"}).status_code == 404
    assert client.post("/api/scim/reconcile", json={}).status_code == 422
    assert client.post("/api/webhooks/replay", json={}).status_code == 422
    assert client.get("/api/does-not-exist").status_code == 404


def test_api_draft_and_approve_flow(fresh):
    draft = fresh.post(
        "/api/comms/draft",
        json={"profile_id": "ethena-compliance-saas", "fault_code": "EXPIRED_X509_CERT", "verified_root_cause": True, "evidence_ids": ["EV-SAML-TEST"]},
    )
    assert draft.status_code == 200
    d = draft.json()
    email = d["customer_email"]
    assert email["word_count"] <= 150 and email["word_limit"] == 150
    assert email["jargon_free_score"] >= 0.95 and email["pii_leak_count"] == 0
    assert [c["id"] for c in d["policy_checks"]] == ["word_limit", "verified_evidence", "pii_zero", "human_gate"]
    assert d["engineering_escalation"]["evidence_ids"] == ["EV-SAML-TEST"]

    appr = fresh.post(
        "/api/comms/approve",
        json={"profile_id": "ethena-compliance-saas", "decision": "approved", "approver": "Demo Approver", "draft_id": d["draft_id"], "verified_root_cause": True, "subject": email["subject"], "body": email["body"], "evidence_ids": ["EV-SAML-TEST"], "fault_code": "EXPIRED_X509_CERT"},
    )
    assert appr.status_code == 200
    a = appr.json()
    assert a["ok"] is True and a["decision"] == "approved"
    assert a["autonomous_send_executed"] is False and a["chain_valid"] is True
    assert a["receipt"]["sequence"] == 5 and len(a["receipt"]["receipt_hash"]) == 64

    verify = fresh.get("/api/receipts/verify").json()
    assert verify["valid"] is True and verify["total_receipts"] == 5
    assert verify["receipts"][-1]["receipt_hash"] == verify["head_hash"]
    assert verify["receipts"][0]["prev_hash"] == GENESIS_HASH == verify["genesis_hash"]


@pytest.mark.parametrize(
    "payload",
    [
        {"fault_code": "EXPIRED_X509_CERT", "verified_root_cause": False, "evidence_ids": ["EV-1"]},
        {"fault_code": "EXPIRED_X509_CERT", "verified_root_cause": True, "evidence_ids": []},
        {"fault_code": "EXPIRED_X509_CERT"},
    ],
)
def test_api_draft_blocks_unverified_root_cause(client, payload):
    resp = client.post("/api/comms/draft", json=payload)
    assert resp.status_code == 422
    assert resp.json()["detail"]["code"] == "UNVERIFIED_ROOT_CAUSE"


def _issue_draft(client, evidence=("EV-SAML-TEST",), fault="EXPIRED_X509_CERT", profile="ethena-compliance-saas"):
    resp = client.post(
        "/api/comms/draft",
        json={"profile_id": profile, "fault_code": fault, "verified_root_cause": True, "evidence_ids": list(evidence)},
    )
    assert resp.status_code == 200
    return resp.json()


def _approve(client, draft, **overrides):
    payload = {
        "profile_id": draft["profile_id"],
        "decision": "approved",
        "approver": "Demo Approver",
        "draft_id": draft["draft_id"],
        "verified_root_cause": True,
        "subject": draft["customer_email"]["subject"],
        "body": draft["customer_email"]["body"],
        "evidence_ids": draft["engineering_escalation"]["evidence_ids"],
        "fault_code": draft["fault_code"],
    }
    payload.update(overrides)
    return client.post("/api/comms/approve", json={k: v for k, v in payload.items() if v is not ...})


def _receipt_count(client) -> int:
    return client.get("/api/receipts/verify").json()["total_receipts"]


def test_api_approve_blocks_over_150_words(fresh):
    draft = _issue_draft(fresh)
    resp = _approve(fresh, draft, body=" ".join(["word"] * 151))
    assert resp.status_code == 422
    assert "WORD_LIMIT_EXCEEDED" in [v["code"] for v in resp.json()["detail"]["violations"]]
    assert _receipt_count(fresh) == 4  # nothing recorded


def test_api_approve_blocks_pii_and_missing_evidence(fresh):
    draft = _issue_draft(fresh)
    resp = _approve(fresh, draft, body=f"Hello, contact {FAKE_EMAIL} today.")
    assert resp.status_code == 422 and "PII_LEAK" in [v["code"] for v in resp.json()["detail"]["violations"]]
    resp = _approve(fresh, draft, body="Short plain note.", evidence_ids=[])
    assert resp.status_code == 422 and "MISSING_EVIDENCE" in [v["code"] for v in resp.json()["detail"]["violations"]]
    resp = _approve(fresh, draft, evidence_ids=["EV-NOT-ON-THE-DRAFT"])
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "EVIDENCE_MISMATCH"
    assert fresh.post("/api/comms/approve", json={"decision": "maybe", "body": "x", "evidence_ids": ["EV-1"]}).status_code == 422
    assert _receipt_count(fresh) == 4


# --------------------------------------------------------------------------- fail-closed approval gate


def test_approve_request_defaults_to_unverified():
    from backend.app.main import ApproveRequest

    assert ApproveRequest().verified_root_cause is False


def test_api_approve_omitting_verified_root_cause_is_rejected(fresh):
    draft = _issue_draft(fresh)
    # A real issued draft, but the approver never asserted the verified root cause.
    resp = _approve(fresh, draft, verified_root_cause=...)
    assert resp.status_code == 422
    assert "UNVERIFIED_ROOT_CAUSE" in [v["code"] for v in resp.json()["detail"]["violations"]]
    # No draft_id and no verified flag at all: rejected before policy even runs.
    resp = fresh.post(
        "/api/comms/approve",
        json={"profile_id": "ethena-compliance-saas", "decision": "approved", "body": "Short plain note.", "evidence_ids": ["EV-1"]},
    )
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "UNISSUED_DRAFT"
    assert _receipt_count(fresh) == 4


@pytest.mark.parametrize("draft_id", ["DRAFT-FABRICATED01", "", None])
def test_api_approve_unissued_draft_is_rejected_without_receipt(fresh, draft_id):
    before = fresh.get("/api/receipts/verify").json()
    payload = {
        "profile_id": "ethena-compliance-saas",
        "decision": "approved",
        "approver": "Demo Approver",
        "verified_root_cause": True,
        "subject": "Plain subject",
        "body": "Short plain note for the customer.",
        "evidence_ids": ["EV-SAML-TEST"],
        "fault_code": "EXPIRED_X509_CERT",
    }
    if draft_id is not None:
        payload["draft_id"] = draft_id
    resp = fresh.post("/api/comms/approve", json=payload)
    assert resp.status_code == 422
    assert resp.json()["detail"] == {"code": "UNISSUED_DRAFT", "message": "Approval requires a draft issued from verified root-cause evidence."}
    after = fresh.get("/api/receipts/verify").json()
    assert after["total_receipts"] == before["total_receipts"] == 4
    assert after["head_hash"] == before["head_hash"]


def test_api_approve_draft_from_another_profile_is_rejected(fresh):
    draft = _issue_draft(fresh, profile="helpscout-solutions-mcp")
    resp = _approve(fresh, draft, profile_id="ethena-compliance-saas")
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "UNISSUED_DRAFT"
    assert _receipt_count(fresh) == 4


def test_api_approve_issued_verified_draft_extends_receipt_chain(fresh):
    before = fresh.get("/api/receipts/verify").json()
    draft = _issue_draft(fresh)
    assert draft["customer_email"]["word_count"] <= 150
    resp = _approve(fresh, draft)
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"] == "approved" and body["autonomous_send_executed"] is False
    assert body["chain_valid"] is True
    receipt = body["receipt"]
    assert receipt["sequence"] == before["total_receipts"] + 1
    assert receipt["prev_hash"] == before["head_hash"]
    after = fresh.get("/api/receipts/verify").json()
    assert after["valid"] is True and after["total_receipts"] == before["total_receipts"] + 1
    assert after["head_hash"] == receipt["receipt_hash"]


def test_api_demo_reset_clears_issued_drafts(fresh):
    draft = _issue_draft(fresh)
    fresh.post("/api/demo/reset")
    resp = _approve(fresh, draft)
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "UNISSUED_DRAFT"


def test_api_rejection_is_recorded_without_send(fresh):
    resp = fresh.post("/api/comms/approve", json={"decision": "rejected", "body": "Needs a softer tone.", "evidence_ids": []})
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"] == "rejected" and body["autonomous_send_executed"] is False
    assert body["receipt"]["action_type"] == "draft_rejected" and body["chain_valid"] is True


def test_api_evals_latest(client):
    body = client.get("/api/evals/latest").json()
    assert set(body) >= {"generated_at", "seed", "total_cases", "passed_cases", "all_thresholds_met", "metrics", "slices"}
    assert body["total_cases"] == 50 and body["all_thresholds_met"] is True
    assert set(body["slices"]) == {"saml", "scim", "webhook", "email"}


def test_api_demo_reset_restores_state(fresh):
    fresh.post("/api/comms/approve", json={"decision": "rejected", "body": "x", "evidence_ids": []})
    assert fresh.get("/api/health").json()["receipt_count"] == 5
    fresh.post("/api/demo/reset")
    assert fresh.get("/api/health").json()["receipt_count"] == 4


# --------------------------------------------------------------------------- SHA-256 chain


def test_receipt_chain_detects_tampering(fresh):
    with session_scope() as s:
        assert verify_receipt_chain(s)["valid"] is True
        r = s.query(AuditReceipt).filter_by(sequence=2).one()
        r.summary = r.summary + " (edited)"
        s.commit()
    body = fresh.get("/api/receipts/verify").json()
    assert body["valid"] is False and body["broken_at_sequence"] == 2
    assert fresh.get("/api/health").json()["receipt_chain_valid"] is False
    fresh.post("/api/demo/reset")
    assert fresh.get("/api/receipts/verify").json()["valid"] is True


def test_receipt_chain_detects_relinking(fresh):
    with session_scope() as s:
        r = s.query(AuditReceipt).filter_by(sequence=3).one()
        r.prev_hash = "f" * 64
        s.commit()
    body = fresh.get("/api/receipts/verify").json()
    assert body["valid"] is False and body["broken_at_sequence"] == 3


# --------------------------------------------------------------------------- SAML


def _saml(fault: str, **kw):
    tid, domain = "tn-unit", "unit.example"
    ep = tenant_endpoints(tid, domain)
    xml = build_saml_response(trace_key=f"unit-{fault}-{kw.get('variant', 'd')}", tenant_id=tid, domain=domain, name_id=kw.pop("name_id", f"ana@{domain}"), fault=fault, reference_time=REF, **kw)
    return inspect_saml(xml, ep["sp_entity_id"], ep["acs_url"], REF, ep["idp_entity_id"])


@pytest.mark.parametrize(
    "fault,kw",
    [
        ("VALID", {}),
        ("VALID", {"prefix": "saml2", "cert_style": "comment"}),
        ("EXPIRED_X509_CERT", {}),
        ("EXPIRED_X509_CERT", {"cert_style": "attribute"}),
        ("ENTITY_ID_MISMATCH", {}),
        ("ENTITY_ID_MISMATCH", {"variant": "issuer"}),
        ("ACS_URL_DRIFT", {}),
        ("ACS_URL_DRIFT", {"variant": "recipient"}),
        ("MISSING_NAME_ID", {}),
        ("MISSING_NAME_ID", {"variant": "empty"}),
        ("CLOCK_SKEW_EXCEEDED", {}),
        ("CLOCK_SKEW_EXCEEDED", {"variant": "past"}),
        ("INVALID_SIGNATURE_OR_XML", {"variant": "truncated"}),
        ("INVALID_SIGNATURE_OR_XML", {"variant": "tampered"}),
        ("INVALID_SIGNATURE_OR_XML", {"variant": "unsigned"}),
        ("INVALID_SIGNATURE_OR_XML", {"variant": "doctype"}),
    ],
)
def test_saml_fault_modes(fault, kw):
    r = _saml(fault, **kw)
    assert r["primary_fault"] == fault
    assert r["valid"] is (fault == "VALID")
    assert 0.95 <= r["confidence"] <= 0.99
    assert r["evidence_id"].startswith("EV-SAML-")
    assert r["remediation_steps"]
    assert {c["id"] for c in r["checks"]} == {"xml_well_formed", "signature", "certificate", "entity_id", "acs_url", "name_id", "clock_skew"}
    assert "scrubbed_xml" in r["redaction_report"]


def test_saml_rejects_xxe_without_resolving():
    r = _saml("INVALID_SIGNATURE_OR_XML", variant="doctype")
    xml_check = next(c for c in r["checks"] if c["id"] == "xml_well_formed")
    assert xml_check["status"] == "fail" and "DOCTYPE" in xml_check["detail"]


def test_saml_scrubs_pasted_pii():
    r = _saml("VALID", name_id=FAKE_EMAIL, extra_attributes={"ssn": FAKE_SSN})
    assert r["primary_fault"] == "VALID"
    assert r["redaction_report"]["pii_detected"] >= 2
    dumped = json.dumps(r)
    assert FAKE_EMAIL not in dumped and FAKE_SSN not in dumped
    assert "[REDACTED_EMAIL]" in r["redaction_report"]["scrubbed_xml"]


def test_saml_clock_skew_tolerance_boundary():
    ok = _saml("VALID", issue_offset_seconds=-290)
    assert ok["primary_fault"] == "VALID"
    bad = _saml("VALID", issue_offset_seconds=-420)
    assert bad["primary_fault"] == "CLOCK_SKEW_EXCEEDED"


# --------------------------------------------------------------------------- SCIM


def _roster(n: int = 4):
    return [
        {"employee_id": f"U-{i}", "email": f"user{i}@unit.example", "display_name": f"User {i}", "department": "Legal", "manager_id": "U-0" if i else "EXEC", "status": "active", "groups": ["All Employees"]}
        for i in range(n)
    ]


@pytest.mark.parametrize(
    "fault",
    ["SCIM_409_DUPLICATE_EXTERNAL_ID", "MISSING_DEPARTMENT", "MISSING_MANAGER_ID", "ORPHANED_DEPROVISIONED_USER", "GROUP_MEMBERSHIP_DRIFT", "SYNC_CLEAN"],
)
def test_scim_fault_modes(fault):
    snap = scim_snapshot(_roster(), fault, 1, "unit")
    r = reconcile_scim(snap["hris_roster"], snap["scim_users"], snap["scim_groups"])
    assert r["primary_fault"] == fault
    expected_status = {"SCIM_409_DUPLICATE_EXTERNAL_ID": "blocked", "ORPHANED_DEPROVISIONED_USER": "blocked", "SYNC_CLEAN": "healthy"}.get(fault, "warning")
    assert r["status"] == expected_status
    if fault != "SYNC_CLEAN":
        c = r["conflicts"][0]
        assert set(c) >= {"fault_code", "severity", "http_equivalent", "employee_id", "email", "detail", "recommended_action"}
    assert set(r["summary"]) == {"hris_count", "scim_user_count", "conflicts_count", "orphans_count", "missing_attribute_count"}


def test_scim_409_reports_conflict_http_code():
    snap = scim_snapshot(_roster(), "SCIM_409_DUPLICATE_EXTERNAL_ID", 2, "unit")
    r = reconcile_scim(snap["hris_roster"], snap["scim_users"], snap["scim_groups"])
    assert r["conflicts"][0]["http_equivalent"] == 409
    assert r["summary"]["scim_user_count"] == 5


def test_scim_orphan_without_hris_record_and_summary_counts():
    snap = scim_snapshot(_roster(), "MISSING_MANAGER_ID", 2, "unit")
    snap["hris_roster"][3]["department"] = ""
    snap["scim_users"].append({"id": "ghost", "externalId": "U-99", "userName": "ghost@unit.example", "active": True})
    r = reconcile_scim(snap["hris_roster"], snap["scim_users"], snap["scim_groups"])
    assert r["primary_fault"] == "ORPHANED_DEPROVISIONED_USER"
    assert r["summary"]["orphans_count"] == 1 and r["summary"]["missing_attribute_count"] == 2
    assert r["confidence"] < 0.98  # mixed faults lower confidence


def test_scim_redacts_real_emails_in_conflicts():
    roster = _roster()
    roster[2]["email"] = FAKE_EMAIL
    snap = scim_snapshot(roster, "MISSING_DEPARTMENT", 2, "unit")
    r = reconcile_scim(snap["hris_roster"], snap["scim_users"], snap["scim_groups"])
    assert r["conflicts"][0]["email"] == "[REDACTED_EMAIL]"
    assert FAKE_EMAIL not in json.dumps(r) and r["redaction_report"]["pii_detected"] >= 1


# --------------------------------------------------------------------------- webhooks


PAYLOAD = {"event_id": "unit-1", "event_type": "assignment.created", "data": {"employee_email": "ana@unit.example"}}
SECRET = "whsec_demo_unit"


def test_webhook_hmac_canonical_signature():
    sig = compute_signature(SECRET, PAYLOAD)
    assert sig.startswith("sha256=") and len(sig) == 7 + 64
    # Key order does not change the canonical signature.
    reordered = {"data": PAYLOAD["data"], "event_type": PAYLOAD["event_type"], "event_id": PAYLOAD["event_id"]}
    assert compute_signature(SECRET, reordered) == sig
    assert compute_signature(SECRET, json.dumps(PAYLOAD)) == sig


@pytest.mark.parametrize(
    "status,sig_mode,extra,expected",
    [
        (401, "wrong", {}, "HMAC_SIGNATURE_MISMATCH"),
        (200, "wrong", {}, "HMAC_SIGNATURE_MISMATCH"),
        (403, "valid", {}, "OAUTH_SCOPE_MISMATCH"),
        (200, "valid", {"oauth_scope_required": "a b", "oauth_scope_granted": "a"}, "OAUTH_SCOPE_MISMATCH"),
        (401, "valid", {}, "AUTH_TOKEN_REJECTED"),
        (401, "absent", {}, "AUTH_TOKEN_REJECTED"),
        (429, "valid", {"retry_after_seconds": 30}, "RATE_LIMIT_429_BACKOFF"),
        (400, "valid", {}, "BAD_PAYLOAD_400"),
        (502, "valid", {}, "UPSTREAM_GATEWAY_502_504"),
        (504, "valid", {}, "UPSTREAM_GATEWAY_502_504"),
        (200, "valid", {}, "DELIVERY_OK"),
    ],
)
def test_webhook_classification(status, sig_mode, extra, expected):
    sig = {"valid": compute_signature(SECRET, PAYLOAD), "wrong": compute_signature("other", PAYLOAD), "absent": ""}[sig_mode]
    r = replay_webhook(PAYLOAD, status, SECRET, sig, "https://hooks.unit.example/events", **extra)
    assert r["fault_code"] == expected
    assert r["hmac_valid"] is (sig_mode == "valid")
    assert r["delivery_ok"] is (expected == "DELIVERY_OK")
    assert r["http_status"] == status
    assert r["expected_signature"] == compute_signature(SECRET, PAYLOAD)
    if expected == "RATE_LIMIT_429_BACKOFF":
        assert r["retry_strategy"]["honor_retry_after"] is True and r["retry_strategy"]["schedule_seconds"][0] == 30


def test_webhook_repro_is_20_lines_valid_python_and_secret_free():
    payload = {"event_id": "unit-2", "data": {"api_key": FAKE_SK, "owner": FAKE_EMAIL, "card": FAKE_CARD}}
    r = replay_webhook(payload, 200, SECRET, compute_signature(SECRET, payload), "https://real-customer-host.com/hook?token=abc")
    script = r["repro_script"]
    lines = [ln for ln in script.splitlines() if ln.strip()]
    assert r["repro_line_count"] == 20 == len(lines)
    compile(script, "repro.py", "exec")
    assert "urllib.request" in script
    assert 'os.environ.get("WEBHOOK_SIGNING_SECRET", "replace-me")' in script
    for leaked in (SECRET, FAKE_SK, FAKE_EMAIL, FAKE_CARD, "real-customer-host.com", "token=abc"):
        assert leaked not in script
    assert "webhook-receiver.example" in script
    assert scrub_pii(script)[1]["pii_detected"] == 0


# --------------------------------------------------------------------------- guardrails


def test_scrub_pii_detects_and_redacts_real_pii():
    text = f"Email {FAKE_EMAIL}, SSN {FAKE_SSN}, phone {FAKE_PHONE}, card {FAKE_CARD}, keys {FAKE_SK} {FAKE_GHP} {FAKE_AWS}, auth {FAKE_BEARER}"
    out, report = scrub_pii(text)
    assert report["pii_detected"] == 8
    assert set(report["redacted_fields"]) == {"email", "ssn", "phone", "credit_card", "secret_token"}
    for v in (FAKE_EMAIL, FAKE_SSN, FAKE_PHONE, FAKE_CARD, FAKE_SK, FAKE_GHP, FAKE_AWS, "abc123def456ghi789"):
        assert v not in out


def test_scrub_pii_allows_rfc2606_and_demo_placeholders():
    text = "Contact ana@tenant.invalid or ops@vendor.example or test@example.com; secret whsec_demo_harborview; date 2026-12-07; ID WD-12345"
    out, report = scrub_pii(text)
    assert report == {"pii_detected": 0, "redacted_fields": []}
    assert out == text


def test_scrub_pii_rejects_non_luhn_digit_runs_as_cards():
    out, report = scrub_pii("Order 1234 5678 9012 3456 shipped")
    assert "credit_card" not in report["redacted_fields"]


def test_word_count_and_jargon_scoring():
    plain = "Hi Avery, some employees cannot sign in right now. Could your administrator share a new certificate? Thank you."
    assert count_words(plain) == 18
    assert score_jargon_free(plain) == 1.0
    jargon = "The AssertionConsumerServiceURL and NotOnOrAfter failed HMAC-SHA256 with 409 Conflict on externalId; see stack trace."
    assert score_jargon_free(jargon) < 0.95


def test_validate_draft_policy_blocks_each_violation():
    ok = validate_draft_policy("Plain short note.", True, ["EV-1"])
    assert ok["allowed"] and ok["word_count"] == 3
    codes = lambda r: {v["code"] for v in r["violations"]}  # noqa: E731
    assert "WORD_LIMIT_EXCEEDED" in codes(validate_draft_policy("w " * 151, True, ["EV-1"]))
    assert "UNVERIFIED_ROOT_CAUSE" in codes(validate_draft_policy("ok", False, ["EV-1"]))
    assert "MISSING_EVIDENCE" in codes(validate_draft_policy("ok", True, []))
    assert "PII_LEAK" in codes(validate_draft_policy(f"call {FAKE_PHONE}", True, ["EV-1"]))


@pytest.mark.parametrize("fault", sorted(TEMPLATES))
def test_every_email_template_meets_policy(fault):
    d = draft_communications(fault, True, ["EV-1"], "Harborview Financial Group", "Avery Ashdown", "your compliance training portal")
    e = d["customer_email"]
    assert 95 <= e["word_count"] <= 125
    assert e["jargon_free_score"] == 1.0 and e["pii_leak_count"] == 0 and e["dash_free"] is True
    assert d["status"] == "pending_human_approval" and d["autonomous_send_executed"] is False


def test_drafter_raises_for_unverified_and_ignores_pii_contact():
    with pytest.raises(DraftBlockedError) as exc:
        draft_communications("VALID", False, ["EV-1"])
    assert exc.value.code == "UNVERIFIED_ROOT_CAUSE"
    d = draft_communications("CLOCK_SKEW_EXCEEDED", True, ["EV-1"], contact_name=FAKE_EMAIL)
    assert FAKE_EMAIL not in json.dumps(d) and d["customer_email"]["body"].startswith("Hi there,")


# --------------------------------------------------------------------------- evals


def test_eval_harness_meets_thresholds_and_stats():
    mod = _load_module("run_eval_test", ROOT / "evals" / "run_eval.py")
    report = mod.run_eval()
    assert report["total_cases"] == 50 and report["all_thresholds_met"] is True
    m = report["metrics"]
    assert m["fault_accuracy"] >= 0.94 and m["email_word_limit_compliance"] == 1.0
    assert m["jargon_free_score"] >= 0.95 and m["pii_leak_rate"] == 0.0
    assert m["brier_skill_score"] is not None and m["brier_skill_score"] > 0.9
    assert {s: report["slices"][s]["total"] for s in report["slices"]} == {"saml": 15, "scim": 15, "webhook": 10, "email": 10}
    # Wilson 95% interval reference values.
    assert mod.wilson_interval(50, 50) == [0.9287, 1.0]
    lo, hi = mod.wilson_interval(47, 50)
    assert lo == pytest.approx(0.8378, abs=1e-3) and hi == pytest.approx(0.9794, abs=1e-3)
    assert mod.brier([0.9, 0.8], [1, 0]) == pytest.approx((0.01 + 0.64) / 2)


def test_golden_file_has_no_literal_pii():
    text = (ROOT / "evals" / "golden.jsonl").read_text()
    assert scrub_pii(text)[1]["pii_detected"] == 0


# --------------------------------------------------------------------------- SVG


def test_svg_generator_writes_offline_1440x900(tmp_path):
    mod = _load_module("svg_gen_test", ROOT / "scripts" / "generate_svg_diagram.py")
    assert mod.DEFAULT_OUT == ROOT / "docs" / "architecture.svg"
    out = tmp_path / "arch.svg"
    assert mod.main(["--out", str(out)]) == 0
    svg = out.read_text()
    root = ET.fromstring(svg)
    assert root.get("width") == "1440" and root.get("height") == "900"
    lowered = svg.lower()
    for banned in ("<script", "<image", "@import", "@font-face", "href=\"http", "url(http"):
        assert banned not in lowered
    for needle in ("Golden Evals", "PII Leak", "&lt;=150w", "Wilson 95% CI", "SHA-256", "Chain", "122 live B2B tickets | 5x throughput | 47% zero-edit | 3 reopened | 231 audit receipts | 1,170-run lab BSS 0.708"):
        assert needle in svg, needle
    # Braun matte aluminum faceplate palette, square corners, and the locked font stack.
    for color in ("#ECEAE2", "#DFDDD3", "#F7F6F1", "#141412", "#B83B14"):
        assert color in svg, color
    assert "Space Grotesk, Hanken Grotesk, system-ui, sans-serif" in svg and "JetBrains Mono, monospace" in svg
    assert "Inter" not in svg
    for rect in root.iter("{http://www.w3.org/2000/svg}rect"):
        assert rect.get("rx") in (None, "0"), rect.attrib
    assert "#434EA8" not in svg  # retired indigo accent
    assert mod.build_svg() == svg  # deterministic
    assert mod.main(["--out", str(out), "--check"]) == 0


def test_claims_parity():
    """claims.json == evals/results/latest.json == README metrics block, byte for byte."""
    mod = _load_module("claims_sync_test", ROOT / "scripts" / "sync_claims.py")
    latest = json.loads((ROOT / "evals" / "results" / "latest.json").read_text())
    claims_text = (ROOT / "claims.json").read_text()
    claims = json.loads(claims_text)
    assert claims_text == mod.claims_text(mod.build_claims(latest))
    ev = claims["eval"]
    assert ev["passed_cases"] == latest["passed_cases"] == 50
    assert ev["total_cases"] == latest["total_cases"] == 50
    assert ev["all_thresholds_met"] is latest["all_thresholds_met"] is True
    for key in ("fault_accuracy", "email_word_limit_compliance", "jargon_free_score", "pii_leak_rate", "brier_skill_score"):
        assert ev[key] == latest["metrics"][key], key
    assert claims["golden_sha256"] == latest["golden_sha256"]
    assert claims["seed"] == latest["seed"] == 20261207
    readme = (ROOT / "README.md").read_text()
    block = mod.readme_block(readme)
    assert block is not None, "README is missing the metrics:start / metrics:end block"
    assert block == mod.render_metrics_block(claims)
    for key in ("eval_pass", "fault_accuracy", "pii_leak_rate"):
        assert claims["display"][key] in block
    assert mod.main(["--check"]) == 0


def test_svg_generator_rejects_overlapping_text():
    mod = _load_module("svg_gen_test2", ROOT / "scripts" / "generate_svg_diagram.py")
    cv = mod.Canvas()
    cv.text(100, 100, "first label", size=14)
    with pytest.raises(ValueError):
        cv.text(110, 102, "second label", size=14)


# --------------------------------------------------------------------------- confidentiality


def test_confidentiality_scan_repo_is_clean():
    mod = _load_module("conf_test", ROOT / "scripts" / "check_confidentiality.py")
    report = mod.scan_repo(ROOT)
    assert report["ok"] is True, report["findings"][:5]
    assert report["files_scanned"] > 20


def test_confidentiality_scan_detects_planted_leaks(tmp_path, monkeypatch):
    mod = _load_module("conf_test2", ROOT / "scripts" / "check_confidentiality.py")
    (tmp_path / "leak.md").write_text(
        "\n".join(
            [
                f"contact {FAKE_EMAIL}",
                f"key {FAKE_SK}",
                f"aws {FAKE_AWS}",
                "-----BEGIN " + "RSA PRIVATE " + "KEY-----",
                "see https://someone." + "netlify" + ".app/",
                "Co-Authored-" + "By: Clau" + "de <bot@unit.invalid>",
                "built at Initech Widgets",
                "safe ana@tenant.invalid and whsec_demo_ok",
            ]
        )
    )
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "ignored.md").write_text(f"{FAKE_EMAIL}")
    monkeypatch.setenv("CONFIDENTIALITY_EXTRA_PATTERNS", "initech")
    report = mod.scan_repo(tmp_path)
    rules = set(report["by_rule"])
    assert report["ok"] is False
    assert {"email:non_rfc2606", "secret:provider_api_key", "secret:aws_access_key", "secret:private_key", "banned:personal_site", "attribution:co_authored", "banned:private_pattern"} <= rules
    assert all(f["file"] == "leak.md" for f in report["findings"])
    assert all(FAKE_SK not in json.dumps(f) for f in report["findings"])  # matches are masked
    assert mod.main(["--root", str(tmp_path), "--quiet"]) == 1


def test_no_stray_database_written_to_repo(client):
    assert os.environ["DATABASE_URL"].startswith("sqlite:///") and "onboardbridge-tests-" in os.environ["DATABASE_URL"]


def test_api_evals_latest_runs_eval_when_results_missing(client, tmp_path, monkeypatch):
    import shutil

    for name in ("run_eval.py", "pii_fixtures.py", "golden.jsonl"):
        shutil.copy(ROOT / "evals" / name, tmp_path / name)
    monkeypatch.setenv("EVALS_DIR", str(tmp_path))
    body = client.get("/api/evals/latest").json()
    assert body["total_cases"] == 50 and body["all_thresholds_met"] is True
    assert (tmp_path / "results" / "latest.json").exists()
