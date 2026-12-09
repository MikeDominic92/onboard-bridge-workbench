"""Database layer: SQLAlchemy 2.x models (SQLite + PostgreSQL 16) and the
tamper-evident SHA-256 audit receipt chain."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Iterator

from sqlalchemy import (
    Boolean,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    func,
    select,
    text,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from .config import get_settings

GENESIS_HASH = "0" * 64

TABLE_NAMES = (
    "customer_tenants",
    "hris_users",
    "integration_events",
    "saml_diagnostics",
    "scim_sync_runs",
    "webhook_deliveries",
    "issued_drafts",
    "draft_approvals",
    "audit_receipts",
)


# --------------------------------------------------------------------------- helpers


def canonical_json(obj: Any) -> str:
    """Stable JSON used for every digest: sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# --------------------------------------------------------------------------- models


class Base(DeclarativeBase):
    pass


class CustomerTenant(Base):
    __tablename__ = "customer_tenants"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    profile_id: Mapped[str] = mapped_column(String(64), index=True)
    name: Mapped[str] = mapped_column(String(160))
    domain: Mapped[str] = mapped_column(String(160))
    is_primary: Mapped[bool] = mapped_column(Boolean, default=False)
    primary_idp: Mapped[str] = mapped_column(String(80))
    hris_source: Mapped[str] = mapped_column(String(80))
    sp_entity_id: Mapped[str] = mapped_column(String(255))
    idp_entity_id: Mapped[str] = mapped_column(String(255))
    acs_url: Mapped[str] = mapped_column(String(255))
    webhook_url: Mapped[str] = mapped_column(String(255))
    webhook_secret_ref: Mapped[str] = mapped_column(String(120))
    region: Mapped[str] = mapped_column(String(40))
    seats: Mapped[int] = mapped_column(Integer)
    health_status: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[str] = mapped_column(String(32))


class HrisUser(Base):
    __tablename__ = "hris_users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("customer_tenants.id"), index=True)
    employee_id: Mapped[str] = mapped_column(String(40))
    email: Mapped[str] = mapped_column(String(200))
    display_name: Mapped[str] = mapped_column(String(160))
    title: Mapped[str] = mapped_column(String(120))
    department: Mapped[str] = mapped_column(String(120))
    manager_id: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(20))
    location: Mapped[str] = mapped_column(String(80))
    start_date: Mapped[str] = mapped_column(String(16))


class IntegrationEvent(Base):
    __tablename__ = "integration_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("customer_tenants.id"), index=True)
    profile_id: Mapped[str] = mapped_column(String(64), index=True)
    occurred_at: Mapped[str] = mapped_column(String(32))
    category: Mapped[str] = mapped_column(String(24))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(255))
    detail: Mapped[str] = mapped_column(Text)
    ref_type: Mapped[str] = mapped_column(String(24))
    ref_id: Mapped[str] = mapped_column(String(64))


class SamlDiagnostic(Base):
    __tablename__ = "saml_diagnostics"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("customer_tenants.id"), index=True)
    profile_id: Mapped[str] = mapped_column(String(64), index=True)
    label: Mapped[str] = mapped_column(String(255))
    expected_fault: Mapped[str] = mapped_column(String(40))
    detected_fault: Mapped[str] = mapped_column(String(40))
    confidence: Mapped[float] = mapped_column(Float)
    raw_xml: Mapped[str] = mapped_column(Text)
    expected_entity_id: Mapped[str] = mapped_column(String(255))
    expected_acs_url: Mapped[str] = mapped_column(String(255))
    expected_idp_issuer: Mapped[str] = mapped_column(String(255))
    reference_time: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[str] = mapped_column(String(32))


class ScimSyncRun(Base):
    __tablename__ = "scim_sync_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("customer_tenants.id"), index=True)
    profile_id: Mapped[str] = mapped_column(String(64), index=True)
    label: Mapped[str] = mapped_column(String(255))
    expected_fault: Mapped[str] = mapped_column(String(48))
    detected_fault: Mapped[str] = mapped_column(String(48))
    status: Mapped[str] = mapped_column(String(16))
    hris_count: Mapped[int] = mapped_column(Integer)
    conflicts_count: Mapped[int] = mapped_column(Integer)
    payload_json: Mapped[str] = mapped_column(Text)
    started_at: Mapped[str] = mapped_column(String(32))


class WebhookDelivery(Base):
    __tablename__ = "webhook_deliveries"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("customer_tenants.id"), index=True)
    profile_id: Mapped[str] = mapped_column(String(64), index=True)
    label: Mapped[str] = mapped_column(String(255))
    event_type: Mapped[str] = mapped_column(String(80))
    target_url: Mapped[str] = mapped_column(String(255))
    http_status: Mapped[int] = mapped_column(Integer)
    payload_json: Mapped[str] = mapped_column(Text)
    received_signature: Mapped[str] = mapped_column(String(120))
    signing_secret_ref: Mapped[str] = mapped_column(String(120))
    oauth_scope_required: Mapped[str] = mapped_column(String(120))
    oauth_scope_granted: Mapped[str] = mapped_column(String(120))
    expected_fault: Mapped[str] = mapped_column(String(48))
    detected_fault: Mapped[str] = mapped_column(String(48))
    retry_after_seconds: Mapped[int] = mapped_column(Integer, default=0)
    attempt: Mapped[int] = mapped_column(Integer)
    latency_ms: Mapped[int] = mapped_column(Integer)
    delivered_at: Mapped[str] = mapped_column(String(32))


class IssuedDraft(Base):
    """A draft the server itself issued from verified root-cause evidence.

    ``POST /api/comms/approve`` only approves drafts recorded here, so a client can never
    self-assert ``verified_root_cause`` for text the drafter never produced.
    """

    __tablename__ = "issued_drafts"

    draft_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    profile_id: Mapped[str] = mapped_column(String(64), index=True)
    fault_code: Mapped[str] = mapped_column(String(48))
    evidence_ids_json: Mapped[str] = mapped_column(Text)
    verified_root_cause: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[str] = mapped_column(String(32))
    subject: Mapped[str] = mapped_column(String(255))
    body_sha256: Mapped[str] = mapped_column(String(64))


class DraftApproval(Base):
    __tablename__ = "draft_approvals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    profile_id: Mapped[str] = mapped_column(String(64), index=True)
    tenant_id: Mapped[str] = mapped_column(String(64))
    decision: Mapped[str] = mapped_column(String(24))
    approver: Mapped[str] = mapped_column(String(120))
    fault_code: Mapped[str] = mapped_column(String(48))
    subject: Mapped[str] = mapped_column(String(255))
    body: Mapped[str] = mapped_column(Text)
    word_count: Mapped[int] = mapped_column(Integer)
    evidence_ids_json: Mapped[str] = mapped_column(Text)
    receipt_sequence: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[str] = mapped_column(String(32))


class AuditReceipt(Base):
    __tablename__ = "audit_receipts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sequence: Mapped[int] = mapped_column(Integer, unique=True, index=True)
    created_at: Mapped[str] = mapped_column(String(32))
    profile_id: Mapped[str] = mapped_column(String(64), index=True)
    action_type: Mapped[str] = mapped_column(String(48))
    actor: Mapped[str] = mapped_column(String(120))
    summary: Mapped[str] = mapped_column(Text)
    payload_digest: Mapped[str] = mapped_column(String(64))
    prev_hash: Mapped[str] = mapped_column(String(64))
    receipt_hash: Mapped[str] = mapped_column(String(64))


# --------------------------------------------------------------------------- engine


_engine: Engine | None = None
_engine_url: str | None = None
_SessionLocal: sessionmaker[Session] | None = None


def _normalize_url(url: str) -> str:
    # Accept the common ``postgres://`` alias used by hosting providers.
    if url.startswith("postgres://"):
        return "postgresql://" + url[len("postgres://") :]
    return url


def get_engine() -> Engine:
    """Return a process-wide engine for the current ``DATABASE_URL``.

    The engine is rebuilt if ``DATABASE_URL`` changes (used by the test suite).
    """
    global _engine, _engine_url, _SessionLocal
    url = _normalize_url(get_settings().database_url)
    if _engine is None or url != _engine_url:
        if _engine is not None:
            _engine.dispose()
        kwargs: dict[str, Any] = {"future": True, "pool_pre_ping": True}
        if url.startswith("sqlite"):
            kwargs["connect_args"] = {"check_same_thread": False}
        _engine = create_engine(url, **kwargs)
        _engine_url = url
        _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False, future=True)
    return _engine


def get_sessionmaker() -> sessionmaker[Session]:
    get_engine()
    assert _SessionLocal is not None
    return _SessionLocal


def session_scope() -> Session:
    return get_sessionmaker()()


def get_session() -> Iterator[Session]:
    """FastAPI dependency."""
    session = session_scope()
    try:
        yield session
    finally:
        session.close()


def db_backend() -> str:
    return get_engine().dialect.name


def init_db(reset: bool = False) -> None:
    """Create every table deterministically (optionally dropping them first)."""
    engine = get_engine()
    if engine.dialect.name == "postgresql":
        # pgvector ships in the compose image; the extension is optional for the demo.
        try:
            with engine.begin() as conn:
                conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
        except Exception:  # pragma: no cover - depends on server image
            pass
    if reset:
        Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)


def table_counts(session: Session) -> dict[str, int]:
    models = {
        "customer_tenants": CustomerTenant,
        "hris_users": HrisUser,
        "saml_diagnostics": SamlDiagnostic,
        "scim_sync_runs": ScimSyncRun,
        "webhook_deliveries": WebhookDelivery,
        "integration_events": IntegrationEvent,
        "audit_receipts": AuditReceipt,
        "draft_approvals": DraftApproval,
        "issued_drafts": IssuedDraft,
    }
    return {name: int(session.scalar(select(func.count()).select_from(model)) or 0) for name, model in models.items()}


# --------------------------------------------------------------------------- receipt chain


def compute_receipt_hash(
    *,
    sequence: int,
    created_at: str,
    profile_id: str,
    action_type: str,
    actor: str,
    summary: str,
    payload_digest: str,
    prev_hash: str,
) -> str:
    return sha256_hex(
        canonical_json(
            {
                "sequence": sequence,
                "created_at": created_at,
                "profile_id": profile_id,
                "action_type": action_type,
                "actor": actor,
                "summary": summary,
                "payload_digest": payload_digest,
                "prev_hash": prev_hash,
            }
        )
    )


def receipt_to_dict(r: AuditReceipt) -> dict[str, Any]:
    return {
        "id": r.id,
        "sequence": r.sequence,
        "created_at": r.created_at,
        "profile_id": r.profile_id,
        "action_type": r.action_type,
        "actor": r.actor,
        "summary": r.summary,
        "payload_digest": r.payload_digest,
        "prev_hash": r.prev_hash,
        "receipt_hash": r.receipt_hash,
    }


def append_receipt(
    session: Session,
    *,
    profile_id: str,
    action_type: str,
    actor: str,
    summary: str,
    payload: Any,
    created_at: str | None = None,
) -> AuditReceipt:
    """Append one hash-chained receipt. Caller commits."""
    head = session.scalars(select(AuditReceipt).order_by(AuditReceipt.sequence.desc()).limit(1)).first()
    sequence = (head.sequence + 1) if head else 1
    prev_hash = head.receipt_hash if head else GENESIS_HASH
    created = created_at or utc_now_iso()
    digest = sha256_hex(canonical_json(payload))
    receipt = AuditReceipt(
        sequence=sequence,
        created_at=created,
        profile_id=profile_id,
        action_type=action_type,
        actor=actor,
        summary=summary,
        payload_digest=digest,
        prev_hash=prev_hash,
        receipt_hash=compute_receipt_hash(
            sequence=sequence,
            created_at=created,
            profile_id=profile_id,
            action_type=action_type,
            actor=actor,
            summary=summary,
            payload_digest=digest,
            prev_hash=prev_hash,
        ),
    )
    session.add(receipt)
    session.flush()
    return receipt


def verify_receipt_chain(session: Session) -> dict[str, Any]:
    """Recompute every link from genesis. The first broken link stops trust."""
    rows = list(session.scalars(select(AuditReceipt).order_by(AuditReceipt.sequence.asc())))
    prev = GENESIS_HASH
    broken_at: int | None = None
    receipts: list[dict[str, Any]] = []
    for expected_seq, r in enumerate(rows, start=1):
        recomputed = compute_receipt_hash(
            sequence=r.sequence,
            created_at=r.created_at,
            profile_id=r.profile_id,
            action_type=r.action_type,
            actor=r.actor,
            summary=r.summary,
            payload_digest=r.payload_digest,
            prev_hash=r.prev_hash,
        )
        link_ok = (
            broken_at is None
            and r.sequence == expected_seq
            and r.prev_hash == prev
            and recomputed == r.receipt_hash
        )
        if not link_ok and broken_at is None:
            broken_at = r.sequence
        item = receipt_to_dict(r)
        item["link_valid"] = link_ok
        receipts.append(item)
        prev = r.receipt_hash
    return {
        "valid": broken_at is None,
        "total_receipts": len(rows),
        "genesis_hash": GENESIS_HASH,
        "head_hash": rows[-1].receipt_hash if rows else GENESIS_HASH,
        "verified_at": utc_now_iso(),
        "broken_at_sequence": broken_at,
        "receipts": receipts,
    }
