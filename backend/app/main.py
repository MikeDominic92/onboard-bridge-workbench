"""OnboardBridge FastAPI application (frozen REST contract, 11 endpoints)."""

from __future__ import annotations

import importlib.util
import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, ClassVar, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import DEMO_REFERENCE_TIME, SERVICE_NAME, VERSION, get_settings
from .db import (
    AuditReceipt,
    CustomerTenant,
    DraftApproval,
    HrisUser,
    IssuedDraft,
    IntegrationEvent,
    SamlDiagnostic,
    ScimSyncRun,
    WebhookDelivery,
    append_receipt,
    canonical_json,
    db_backend,
    get_session,
    init_db,
    receipt_to_dict,
    session_scope,
    sha256_hex,
    utc_now_iso,
    verify_receipt_chain,
)
from .guardrails.policy import count_words, scrub_pii, validate_draft_policy
from .profiles import default_profile_id, get_profile, load_profiles
from .seed import seed_database
from .services.comms_drafter import DraftBlockedError, draft_communications
from .services.saml_inspector import inspect_saml
from .services.scim_reconciler import reconcile_scim
from .services.webhook_replay import replay_webhook

MAX_TRACE_BYTES = 512 * 1024


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    with session_scope() as session:
        empty = session.scalar(select(CustomerTenant.id).limit(1)) is None
    if empty:
        seed_database(reset=False)
    yield


app = FastAPI(
    title="OnboardBridge API",
    version=VERSION,
    description="Compliance, HRIS, SAML 2.0, SCIM, and webhook integration workbench (deterministic mock mode).",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5173", "http://localhost:5173", "http://127.0.0.1:4173", "http://localhost:4173"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


# --------------------------------------------------------------------------- helpers


def _require_profile(profile_id: Optional[str]) -> dict[str, Any]:
    profile = get_profile(profile_id)
    if profile is None:
        raise HTTPException(
            status_code=404,
            detail={"code": "UNKNOWN_PROFILE", "message": f"Unknown profile '{profile_id}'.", "profiles": list(load_profiles())},
        )
    return profile


def _tenant_dict(t: CustomerTenant) -> dict[str, Any]:
    return {c.name: getattr(t, c.name) for c in CustomerTenant.__table__.columns}


def _row_dict(row: Any, drop: tuple[str, ...] = ()) -> dict[str, Any]:
    return {c.name: getattr(row, c.name) for c in row.__table__.columns if c.name not in drop}


def _focus_first(items: list[dict[str, Any]], focus_id: Optional[str]) -> list[dict[str, Any]]:
    for item in items:
        item["is_focus"] = item["id"] == focus_id
    return sorted(items, key=lambda i: (not i["is_focus"], i["id"]))


def _too_big(text: str) -> bool:
    return len(text.encode("utf-8", "ignore")) > MAX_TRACE_BYTES


# --------------------------------------------------------------------------- request models


class _Loose(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    # Backwards-compatible request aliases (workbench field name -> canonical field name). A
    # canonical field always wins when both are sent; aliases only fill in missing values.
    ALIASES: ClassVar[dict[str, str]] = {"profile": "profile_id"}

    @model_validator(mode="before")
    @classmethod
    def _apply_aliases(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        out = dict(data)
        for alias, canonical in cls.ALIASES.items():
            if out.get(canonical) is None and out.get(alias) is not None:
                out[canonical] = out[alias]
        return out


class SamlInspectRequest(_Loose):
    raw_xml: Optional[str] = Field(default=None, alias="raw_xml")
    xml: Optional[str] = None
    trace_id: Optional[str] = None
    profile_id: Optional[str] = None
    expected_entity_id: Optional[str] = None
    expected_acs_url: Optional[str] = None
    expected_idp_issuer: Optional[str] = None
    reference_time: Optional[str] = None


class ScimReconcileRequest(_Loose):
    run_id: Optional[str] = None
    profile_id: Optional[str] = None
    hris_roster: Optional[list[dict[str, Any]]] = None
    scim_users: Optional[list[dict[str, Any]]] = None
    scim_groups: Optional[list[dict[str, Any]]] = None


class WebhookReplayRequest(_Loose):
    event_id: Optional[str] = None
    profile_id: Optional[str] = None
    payload: Optional[Any] = None
    http_status: Optional[int] = None
    signing_secret: Optional[str] = None
    received_signature: Optional[str] = None
    target_url: Optional[str] = None
    oauth_scope_required: Optional[Any] = None
    oauth_scope_granted: Optional[Any] = None
    retry_after_seconds: Optional[int] = None


class DraftRequest(_Loose):
    ALIASES: ClassVar[dict[str, str]] = {"profile": "profile_id", "root_cause_verified": "verified_root_cause"}

    profile_id: Optional[str] = None
    fault_code: str
    verified_root_cause: bool = False
    evidence_ids: list[str] = Field(default_factory=list)
    tenant_name: Optional[str] = None
    contact_name: Optional[str] = None


class ApproveRequest(_Loose):
    ALIASES: ClassVar[dict[str, str]] = {"profile": "profile_id", "note": "notes"}

    profile_id: Optional[str] = None
    decision: str = "approved"
    approver: str = "Demo Approver"
    draft_id: Optional[str] = None
    fault_code: Optional[str] = None
    subject: Optional[str] = None
    body: Optional[str] = None
    email_body: Optional[str] = None
    evidence_ids: list[str] = Field(default_factory=list)
    # Fail closed: approval is never presumed verified. The server additionally requires a
    # draft it issued itself (see ``issued_drafts``) before an approval can be recorded.
    verified_root_cause: bool = False
    notes: Optional[str] = None


VALID_DECISIONS = ("approved", "rejected", "changes_requested")
DECISION_ALIASES = {"approve": "approved", "reject": "rejected"}


# --------------------------------------------------------------------------- 1. health


@app.get("/api/health")
def health(session: Session = Depends(get_session)) -> dict[str, Any]:
    settings = get_settings()
    chain = verify_receipt_chain(session)
    return {
        "status": "ok",
        "service": SERVICE_NAME,
        "version": VERSION,
        "llm_mode": settings.llm_mode,
        "db_backend": db_backend(),
        "seed": settings.seed,
        "receipt_chain_valid": chain["valid"],
        "receipt_count": chain["total_receipts"],
        "default_profile": default_profile_id(),
    }


# --------------------------------------------------------------------------- 2. profiles


@app.get("/api/profiles")
def profiles() -> dict[str, Any]:
    return {"default_profile": default_profile_id(), "profiles": list(load_profiles().values())}


# --------------------------------------------------------------------------- 3. reset


@app.post("/api/demo/reset")
def demo_reset() -> dict[str, Any]:
    result = seed_database(reset=True)
    return {"ok": True, "seed": result["seed"], "counts": result["counts"]}


# --------------------------------------------------------------------------- 4. events


@app.get("/api/events")
def events(profile: Optional[str] = Query(default=None), session: Session = Depends(get_session)) -> dict[str, Any]:
    prof = _require_profile(profile)
    pid = prof["id"]
    focus = prof.get("recommended_focus", {})

    tenants = [_tenant_dict(t) for t in session.scalars(select(CustomerTenant).where(CustomerTenant.profile_id == pid).order_by(CustomerTenant.is_primary.desc(), CustomerTenant.id))]
    tenant_names = {t["id"]: t["name"] for t in tenants}
    primary = next((t for t in tenants if t["id"] == prof["tenant_id"]), tenants[0] if tenants else None)
    if primary is None:
        raise HTTPException(status_code=503, detail={"code": "NOT_SEEDED", "message": "Run POST /api/demo/reset to seed demo data."})
    user_count = len(session.scalars(select(HrisUser.id).where(HrisUser.tenant_id.in_(list(tenant_names)))).all())

    evts = [_row_dict(e) for e in session.scalars(select(IntegrationEvent).where(IntegrationEvent.profile_id == pid).order_by(IntegrationEvent.occurred_at.desc(), IntegrationEvent.id))]

    saml = []
    for r in session.scalars(select(SamlDiagnostic).where(SamlDiagnostic.profile_id == pid)):
        d = _row_dict(r)
        d["tenant_name"] = tenant_names.get(r.tenant_id)
        saml.append(d)
    scim = []
    for r in session.scalars(select(ScimSyncRun).where(ScimSyncRun.profile_id == pid)):
        d = _row_dict(r, drop=("payload_json",))
        d["tenant_name"] = tenant_names.get(r.tenant_id)
        d["payload"] = json.loads(r.payload_json)
        scim.append(d)
    hooks = []
    for r in session.scalars(select(WebhookDelivery).where(WebhookDelivery.profile_id == pid)):
        d = _row_dict(r, drop=("payload_json",))
        d["tenant_name"] = tenant_names.get(r.tenant_id)
        d["payload"] = json.loads(r.payload_json)
        d["signing_secret"] = r.signing_secret_ref
        hooks.append(d)

    receipts = [receipt_to_dict(r) for r in session.scalars(select(AuditReceipt).where(AuditReceipt.profile_id == pid).order_by(AuditReceipt.sequence.desc()))]

    summary = {
        "profile_name": prof["name"],
        "archetype": prof["archetype"],
        "tagline": prof["tagline"],
        "kpis": prof["kpis"],
        "open_blockers": sum(1 for e in evts if e["status"] == "open" and e["severity"] == "critical"),
        "recommended_focus": focus,
        "roi_highlights": prof["roi_highlights"],
        "counts": {
            "tenants": len(tenants),
            "hris_users": user_count,
            "saml_traces": len(saml),
            "saml_faulted": sum(1 for s in saml if s["detected_fault"] != "VALID"),
            "scim_runs": len(scim),
            "scim_blocked": sum(1 for s in scim if s["status"] == "blocked"),
            "webhook_deliveries": len(hooks),
            "webhook_failed": sum(1 for h in hooks if h["detected_fault"] != "DELIVERY_OK"),
            "integration_events": len(evts),
            "receipts": len(receipts),
        },
    }
    return {
        "profile_id": pid,
        "profile": prof,
        "tenant": primary,
        "tenants": tenants,
        "summary": summary,
        "events": evts,
        "saml_samples": _focus_first(saml, focus.get("saml_trace_id")),
        "scim_samples": _focus_first(scim, focus.get("scim_run_id")),
        "webhook_samples": _focus_first(hooks, focus.get("webhook_event_id")),
        "receipts": receipts,
    }


# --------------------------------------------------------------------------- 5. SAML


@app.post("/api/saml/inspect")
def saml_inspect(req: SamlInspectRequest, session: Session = Depends(get_session)) -> dict[str, Any]:
    trace: Optional[SamlDiagnostic] = None
    if req.trace_id:
        trace = session.get(SamlDiagnostic, req.trace_id)
        if trace is None:
            raise HTTPException(status_code=404, detail={"code": "UNKNOWN_TRACE", "message": f"No SAML trace '{req.trace_id}'."})
    raw = req.raw_xml or req.xml or (trace.raw_xml if trace else None)
    if not raw or not raw.strip():
        raise HTTPException(status_code=422, detail={"code": "MISSING_XML", "message": "Provide raw_xml or a trace_id."})
    if _too_big(raw):
        raise HTTPException(status_code=413, detail={"code": "TRACE_TOO_LARGE", "message": "SAML trace exceeds 512 KB."})

    if trace is None:
        # Pasted XML: match a stored trace exactly, else infer the tenant from its URLs.
        trace = session.scalars(select(SamlDiagnostic).where(SamlDiagnostic.raw_xml == raw).limit(1)).first()
    tenant: Optional[CustomerTenant] = None
    if trace is not None:
        tenant = session.get(CustomerTenant, trace.tenant_id)
    else:
        for t in session.scalars(select(CustomerTenant).order_by(CustomerTenant.id)):
            if f"/{t.id}" in raw:
                tenant = t
                break
        if tenant is None:
            prof = _require_profile(req.profile_id)
            tenant = session.get(CustomerTenant, prof["tenant_id"])

    result = inspect_saml(
        raw,
        expected_entity_id=req.expected_entity_id or (trace.expected_entity_id if trace else (tenant.sp_entity_id if tenant else None)),
        expected_acs_url=req.expected_acs_url or (trace.expected_acs_url if trace else (tenant.acs_url if tenant else None)),
        reference_time=req.reference_time or (trace.reference_time if trace else DEMO_REFERENCE_TIME),
        expected_idp_issuer=req.expected_idp_issuer or (trace.expected_idp_issuer if trace else (tenant.idp_entity_id if tenant else None)),
        trace_id=trace.id if trace else None,
    )
    result["tenant_id"] = tenant.id if tenant else None
    return result


# --------------------------------------------------------------------------- 6. SCIM


@app.post("/api/scim/reconcile")
def scim_reconcile(req: ScimReconcileRequest, session: Session = Depends(get_session)) -> dict[str, Any]:
    roster, users, groups = req.hris_roster, req.scim_users, req.scim_groups
    if req.run_id:
        run = session.get(ScimSyncRun, req.run_id)
        if run is None:
            raise HTTPException(status_code=404, detail={"code": "UNKNOWN_RUN", "message": f"No SCIM run '{req.run_id}'."})
        snap = json.loads(run.payload_json)
        roster = roster if roster is not None else snap["hris_roster"]
        users = users if users is not None else snap["scim_users"]
        groups = groups if groups is not None else snap["scim_groups"]
    if roster is None or users is None:
        raise HTTPException(status_code=422, detail={"code": "MISSING_ROSTER", "message": "Provide hris_roster and scim_users, or a run_id."})
    if len(roster) > 5000 or len(users) > 5000:
        raise HTTPException(status_code=413, detail={"code": "ROSTER_TOO_LARGE", "message": "Limit is 5,000 rows per side."})
    return reconcile_scim(roster, users, groups or [], run_id=req.run_id)


# --------------------------------------------------------------------------- 7. webhooks


@app.post("/api/webhooks/replay")
def webhooks_replay(req: WebhookReplayRequest, session: Session = Depends(get_session)) -> dict[str, Any]:
    stored: dict[str, Any] = {}
    if req.event_id:
        row = session.get(WebhookDelivery, req.event_id)
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "UNKNOWN_EVENT", "message": f"No webhook delivery '{req.event_id}'."})
        stored = {
            "payload": json.loads(row.payload_json),
            "http_status": row.http_status,
            "signing_secret": row.signing_secret_ref,
            "received_signature": row.received_signature,
            "target_url": row.target_url,
            "oauth_scope_required": row.oauth_scope_required,
            "oauth_scope_granted": row.oauth_scope_granted,
            "retry_after_seconds": row.retry_after_seconds or None,
        }

    def pick(name: str) -> Any:
        v = getattr(req, name)
        return v if v is not None else stored.get(name)

    payload = pick("payload")
    if payload is None:
        raise HTTPException(status_code=422, detail={"code": "MISSING_PAYLOAD", "message": "Provide payload and http_status, or an event_id."})
    if _too_big(payload if isinstance(payload, str) else canonical_json(payload)):
        raise HTTPException(status_code=413, detail={"code": "PAYLOAD_TOO_LARGE", "message": "Payload exceeds 512 KB."})
    return replay_webhook(
        payload=payload,
        http_status=pick("http_status") or 200,
        signing_secret=pick("signing_secret"),
        received_signature=pick("received_signature"),
        target_url=pick("target_url"),
        oauth_scope_required=pick("oauth_scope_required"),
        oauth_scope_granted=pick("oauth_scope_granted"),
        retry_after_seconds=pick("retry_after_seconds"),
        event_id=req.event_id,
    )


# --------------------------------------------------------------------------- 8. draft


@app.post("/api/comms/draft")
def comms_draft(req: DraftRequest, session: Session = Depends(get_session)) -> dict[str, Any]:
    prof = _require_profile(req.profile_id)
    try:
        draft = draft_communications(
            fault_code=req.fault_code,
            verified_root_cause=req.verified_root_cause,
            evidence_ids=req.evidence_ids,
            tenant_name=req.tenant_name or prof["tenant_name"],
            contact_name=req.contact_name or prof.get("contact_name"),
            product_label=prof.get("product_label"),
            profile_id=prof["id"],
        )
    except DraftBlockedError as exc:
        raise HTTPException(status_code=422, detail=exc.to_detail()) from exc

    # The drafter only returns for a verified root cause with cited evidence; record that fact
    # server-side so the approval gate never has to trust the client's word for it.
    evidence = draft["engineering_escalation"]["evidence_ids"]
    email = draft["customer_email"]
    row = session.get(IssuedDraft, draft["draft_id"]) or IssuedDraft(draft_id=draft["draft_id"])
    row.profile_id = prof["id"]
    row.fault_code = draft["fault_code"]
    row.evidence_ids_json = json.dumps(evidence)
    row.verified_root_cause = bool(req.verified_root_cause and evidence)
    row.created_at = utc_now_iso()
    row.subject = email["subject"][:255]
    row.body_sha256 = sha256_hex(email["body"])
    session.add(row)
    session.commit()
    return draft


# --------------------------------------------------------------------------- 9. approve


def _issued_draft(session: Session, draft_id: Optional[str], profile_id: str) -> Optional[IssuedDraft]:
    if not draft_id or not draft_id.strip():
        return None
    row = session.get(IssuedDraft, draft_id.strip())
    if row is None or row.profile_id != profile_id:
        return None
    return row


@app.post("/api/comms/approve")
def comms_approve(req: ApproveRequest, session: Session = Depends(get_session)) -> dict[str, Any]:
    prof = _require_profile(req.profile_id)
    decision = (req.decision or "").strip().lower()
    decision = DECISION_ALIASES.get(decision, decision)
    if decision not in VALID_DECISIONS:
        raise HTTPException(status_code=422, detail={"code": "INVALID_DECISION", "message": f"decision must be one of {list(VALID_DECISIONS)}."})
    body = req.body if req.body is not None else (req.email_body or "")
    requested = [e.strip() for e in req.evidence_ids if isinstance(e, str) and e.strip()]
    issued = _issued_draft(session, req.draft_id, prof["id"])
    issued_evidence: list[str] = json.loads(issued.evidence_ids_json) if issued else []

    if decision == "approved":
        if issued is None:
            raise HTTPException(
                status_code=422,
                detail={"code": "UNISSUED_DRAFT", "message": "Approval requires a draft issued from verified root-cause evidence."},
            )
        unknown = [e for e in requested if e not in issued_evidence]
        if unknown:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "EVIDENCE_MISMATCH",
                    "message": "Approval cites evidence IDs that the issued draft does not: " + ", ".join(unknown),
                    "violations": [{"code": "EVIDENCE_MISMATCH", "message": "Evidence IDs must come from the issued draft."}],
                },
            )
        # Never trust a client flag on its own: both the server-issued draft and the approver
        # must assert the verified root cause.
        effective_verified = bool(issued.verified_root_cause and req.verified_root_cause)
        evidence = requested
    else:
        effective_verified = bool(issued.verified_root_cause and req.verified_root_cause) if issued else False
        evidence = requested or issued_evidence
    policy = validate_draft_policy(body, effective_verified, evidence)
    if decision == "approved":
        if not body.strip():
            raise HTTPException(status_code=422, detail={"code": "POLICY_BLOCKED", "message": "Approved drafts need an email body.", "violations": [{"code": "EMPTY_BODY", "message": "Email body is empty."}], "policy": policy})
        if not policy["allowed"]:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "POLICY_BLOCKED",
                    "message": "Approval blocked by policy: " + ", ".join(v["code"] for v in policy["violations"]),
                    "violations": policy["violations"],
                    "policy": policy,
                },
            )

    approver = scrub_pii(req.approver or "Demo Approver")[0][:120]
    subject = scrub_pii(req.subject or "")[0][:255]
    fault = (issued.fault_code if issued else (req.fault_code or "UNSPECIFIED")).upper()[:48]
    words = count_words(body)
    payload = {
        "draft_id": issued.draft_id if issued else req.draft_id,
        "draft_issued": issued is not None,
        "verified_root_cause": effective_verified,
        "decision": decision,
        "fault_code": fault,
        "subject": subject,
        "body_sha256": sha256_hex(body),
        "word_count": words,
        "evidence_ids": evidence,
        "autonomous_send_executed": False,
    }
    receipt = append_receipt(
        session,
        profile_id=prof["id"],
        action_type=f"draft_{decision}",
        actor=approver,
        summary=f"{approver} {decision.replace('_', ' ')} {fault} customer email ({words} words, {len(evidence)} evidence IDs). No message was sent automatically.",
        payload=payload,
    )
    approval = DraftApproval(
        profile_id=prof["id"],
        tenant_id=prof["tenant_id"],
        decision=decision,
        approver=approver,
        fault_code=fault,
        subject=subject,
        body=scrub_pii(body)[0],
        word_count=words,
        evidence_ids_json=json.dumps(evidence),
        receipt_sequence=receipt.sequence,
        created_at=receipt.created_at,
    )
    session.add(approval)
    session.commit()
    chain = verify_receipt_chain(session)
    return {
        "ok": True,
        "decision": decision,
        "autonomous_send_executed": False,
        "approval_id": approval.id,
        "word_count": words,
        "policy_checks": policy["checks"],
        "receipt": receipt_to_dict(receipt),
        "chain_valid": chain["valid"],
    }


# --------------------------------------------------------------------------- 10. evals


def _load_eval_module():
    path = get_settings().evals_dir / "run_eval.py"
    spec = importlib.util.spec_from_file_location("onboardbridge_run_eval", path)
    if spec is None or spec.loader is None:
        raise HTTPException(status_code=500, detail={"code": "EVAL_MISSING", "message": "evals/run_eval.py not found."})
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@app.get("/api/evals/latest")
def evals_latest() -> dict[str, Any]:
    latest = get_settings().evals_dir / "results" / "latest.json"
    if latest.exists():
        return json.loads(latest.read_text(encoding="utf-8"))
    module = _load_eval_module()
    report = module.run_eval()
    try:
        module.write_report(report, latest)
    except OSError:
        pass  # read-only filesystem: still return the fresh report
    return report


# --------------------------------------------------------------------------- 11. receipts


@app.get("/api/receipts/verify")
def receipts_verify(session: Session = Depends(get_session)) -> dict[str, Any]:
    return verify_receipt_chain(session)


# --------------------------------------------------------------------------- SPA hosting


@app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
def api_not_found(rest: str) -> JSONResponse:
    return JSONResponse(status_code=404, content={"detail": {"code": "NOT_FOUND", "message": f"Unknown API route /api/{rest}"}})


def _mount_spa(application: FastAPI) -> None:
    dist: Path = get_settings().frontend_dist
    index = dist / "index.html"
    if not index.exists():
        return
    assets = dist / "assets"
    if assets.is_dir():
        application.mount("/assets", StaticFiles(directory=assets), name="assets")
    dist_root = dist.resolve()

    @application.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str, request: Request) -> FileResponse:
        candidate = (dist / full_path).resolve()
        if full_path and candidate.is_file() and dist_root in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(index)


_mount_spa(app)
