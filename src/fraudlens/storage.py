"""Persistence for events, cases, local users and tamper-evident audit records."""

from __future__ import annotations

import hashlib
import json
import math
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    select,
    text,
)
from sqlalchemy import event as sqlalchemy_event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

from fraudlens.data.sensitive import reject_prohibited_sensitive_columns


class Base(DeclarativeBase):
    pass


class DuplicateTransactionError(ValueError):
    """Raised when an idempotency reference has already been processed."""


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(32), index=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def is_active(self) -> bool:
        return self.active

    @property
    def is_anonymous(self) -> bool:
        return False

    def get_id(self) -> str:
        return str(self.id)


class Case(Base):
    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    transaction_ref: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    model_name: Mapped[str] = mapped_column(String(80))
    model_score: Mapped[float] = mapped_column(Float)
    risk_percentile: Mapped[float] = mapped_column(Float)
    risk_tier: Mapped[str] = mapped_column(String(12), index=True)
    status: Mapped[str] = mapped_column(String(24), default="NEW", index=True)
    amount: Mapped[float | None] = mapped_column(Float, nullable=True)
    analyst: Mapped[str | None] = mapped_column(String(120), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    audit_events: Mapped[list[AuditEvent]] = relationship(
        back_populates="case", order_by="AuditEvent.id", passive_deletes=True
    )


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="RESTRICT"), index=True)
    actor: Mapped[str] = mapped_column(String(120))
    action: Mapped[str] = mapped_column(String(80))
    details: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    case: Mapped[Case] = relationship(back_populates="audit_events")


class AuditIntegrity(Base):
    __tablename__ = "audit_integrity"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    audit_event_id: Mapped[int] = mapped_column(
        ForeignKey("audit_events.id", ondelete="RESTRICT"), unique=True, index=True
    )
    previous_hash: Mapped[str] = mapped_column(String(64))
    event_hash: Mapped[str] = mapped_column(String(64))


class AuditChainHead(Base):
    __tablename__ = "audit_chain_head"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_hash: Mapped[str] = mapped_column(String(64), default="0" * 64)


class TransactionEvent(Base):
    """Record of each transaction scored by the streaming endpoint."""

    __tablename__ = "transaction_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    transaction_ref: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    model_name: Mapped[str] = mapped_column(String(80))
    model_score: Mapped[float] = mapped_column(Float)
    risk_percentile: Mapped[float] = mapped_column(Float)
    risk_tier: Mapped[str] = mapped_column(String(12), index=True)
    source: Mapped[str] = mapped_column(String(80), default="api")
    scenario: Mapped[str | None] = mapped_column(String(80), nullable=True)
    case_id: Mapped[int | None] = mapped_column(ForeignKey("cases.id"), nullable=True, index=True)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True)


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, np.generic):
        value = value.item()
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, datetime):
        return value.isoformat()
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    return str(value)


def _safe_amount(payload: dict) -> float | None:
    raw = payload.get("Amount", payload.get("amount"))
    try:
        amount = float(raw)
    except (TypeError, ValueError):
        return None
    return amount if math.isfinite(amount) else None


def _audit_digest(event_record: AuditEvent, previous_hash: str) -> str:
    created_at = event_record.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=UTC)
    else:
        created_at = created_at.astimezone(UTC)
    payload = {
        "audit_event_id": event_record.id,
        "case_id": event_record.case_id,
        "actor": event_record.actor,
        "action": event_record.action,
        "details": event_record.details,
        "created_at": created_at.isoformat(),
        "previous_hash": previous_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def append_audit_event(session, *, case_id: int, actor: str, action: str, details: str = "") -> AuditEvent:
    """Append an audit event and its integrity-chain link in the same transaction."""
    head = session.get(AuditChainHead, 1, with_for_update=True)
    if head is None:
        head = AuditChainHead(id=1, event_hash="0" * 64)
        session.add(head)
        session.flush()
    audit = AuditEvent(
        case_id=case_id,
        actor=actor[:120],
        action=action[:80],
        details=details,
        created_at=datetime.now(UTC),
    )
    session.add(audit)
    session.flush()
    digest = _audit_digest(audit, head.event_hash)
    session.add(AuditIntegrity(
        audit_event_id=audit.id,
        previous_hash=head.event_hash,
        event_hash=digest,
    ))
    head.event_hash = digest
    return audit


def verify_audit_chain(session) -> bool:
    """Verify event completeness, content hashes, link order and the stored chain head."""
    events = session.scalars(select(AuditEvent).order_by(AuditEvent.id.asc())).all()
    integrity = session.scalars(select(AuditIntegrity).order_by(AuditIntegrity.id.asc())).all()
    if len(events) != len(integrity):
        return False
    previous_hash = "0" * 64
    for audit, link in zip(events, integrity, strict=True):
        if link.audit_event_id != audit.id or link.previous_hash != previous_hash:
            return False
        if link.event_hash != _audit_digest(audit, previous_hash):
            return False
        previous_hash = link.event_hash
    head = session.get(AuditChainHead, 1)
    return head is not None and head.event_hash == previous_hash


def _install_audit_guards(engine) -> None:
    if engine.dialect.name == "sqlite":
        statements = [
            "CREATE TRIGGER IF NOT EXISTS fraudlens_audit_no_update BEFORE UPDATE ON audit_events "
            "BEGIN SELECT RAISE(ABORT, 'audit_events are append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_audit_no_delete BEFORE DELETE ON audit_events "
            "BEGIN SELECT RAISE(ABORT, 'audit_events are append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_integrity_no_update BEFORE UPDATE ON audit_integrity "
            "BEGIN SELECT RAISE(ABORT, 'audit_integrity is append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_integrity_no_delete BEFORE DELETE ON audit_integrity "
            "BEGIN SELECT RAISE(ABORT, 'audit_integrity is append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_events_no_update BEFORE UPDATE ON transaction_events "
            "BEGIN SELECT RAISE(ABORT, 'transaction_events are append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_events_no_delete BEFORE DELETE ON transaction_events "
            "BEGIN SELECT RAISE(ABORT, 'transaction_events are append-only'); END",
        ]
        with engine.begin() as connection:
            for statement in statements:
                connection.execute(text(statement))
    elif engine.dialect.name == "postgresql":
        with engine.begin() as connection:
            connection.execute(text(
                "CREATE OR REPLACE FUNCTION fraudlens_reject_audit_mutation() RETURNS trigger "
                "LANGUAGE plpgsql AS $fn$ BEGIN RAISE EXCEPTION 'audit records are append-only'; RETURN NULL; END; $fn$"
            ))
            for table in ("audit_events", "audit_integrity", "transaction_events"):
                connection.execute(text(f"DROP TRIGGER IF EXISTS {table}_append_only ON {table}"))
                connection.execute(text(
                    f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
                    "FOR EACH ROW EXECUTE FUNCTION fraudlens_reject_audit_mutation()"
                ))


def _seal_legacy_audit_events(session) -> None:
    """Backfill integrity links for events written before hash chaining was deployed."""
    head = session.get(AuditChainHead, 1, with_for_update=True)
    if head is None:
        head = AuditChainHead(id=1, event_hash="0" * 64)
        session.add(head)
        session.flush()
    sealed_ids = set(session.scalars(select(AuditIntegrity.audit_event_id)).all())
    events = session.scalars(select(AuditEvent).order_by(AuditEvent.id.asc())).all()
    for audit in events:
        if audit.id in sealed_ids:
            continue
        digest = _audit_digest(audit, head.event_hash)
        session.add(AuditIntegrity(
            audit_event_id=audit.id,
            previous_hash=head.event_hash,
            event_hash=digest,
        ))
        head.event_hash = digest
    session.commit()


def make_engine(database_url: str):
    if database_url.startswith("sqlite:///"):
        db_path = database_url.removeprefix("sqlite:///")
        if db_path and db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        engine = create_engine(database_url, connect_args={"check_same_thread": False}, pool_pre_ping=True)

        @sqlalchemy_event.listens_for(engine, "connect")
        def enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        return engine
    return create_engine(database_url, pool_pre_ping=True)


def init_database(database_url: str):
    engine = make_engine(database_url)
    Base.metadata.create_all(engine)
    _install_audit_guards(engine)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    with sessions() as session:
        _seal_legacy_audit_events(session)
    return sessions


def create_cases(
    session,
    scored_frame,
    *,
    actor: str = "system:batch-score",
    feature_columns: list[str] | None = None,
) -> int:
    """Create cases using only declared model features; never retain arbitrary CSV columns."""
    metadata_columns = {
        "transaction_id", "TransactionID", "model_name", "model_score",
        "risk_percentile", "risk_tier", "rank", "decision_threshold",
    }
    reject_prohibited_sensitive_columns(scored_frame.columns)
    retained_features = feature_columns if feature_columns is not None else [
        column for column in scored_frame.columns if column not in metadata_columns
    ]
    reject_prohibited_sensitive_columns(retained_features)
    created = 0
    for row_index, row in scored_frame.iterrows():
        ref = str(row.get("transaction_id", row.get("TransactionID", f"batch-{row_index}")))
        exists = session.scalar(select(Case.id).where(Case.transaction_ref == ref))
        if exists:
            continue
        payload = _json_safe({
            column: row[column]
            for column in retained_features
            if column in row.index
        })
        case = Case(
            transaction_ref=ref,
            model_name=str(row["model_name"]),
            model_score=float(row["model_score"]),
            risk_percentile=float(row["risk_percentile"]),
            risk_tier=str(row["risk_tier"]),
            amount=_safe_amount(payload),
            payload=payload,
        )
        session.add(case)
        session.flush()
        append_audit_event(
            session,
            case_id=case.id,
            actor=actor,
            action="CASE_CREATED",
            details="Transaction added to review queue.",
        )
        created += 1
    session.commit()
    return created


def record_realtime_transaction(
    session,
    *,
    transaction_ref: str,
    scored_row: dict,
    source: str = "api",
    scenario: str | None = None,
) -> tuple[TransactionEvent, Case | None]:
    """Persist a score and its case atomically; database uniqueness is the idempotency gate."""
    payload = _json_safe(scored_row.get("payload", {}))
    reject_prohibited_sensitive_columns(payload.keys())
    risk_tier = str(scored_row["risk_tier"])
    event_record = TransactionEvent(
        transaction_ref=transaction_ref,
        model_name=str(scored_row["model_name"]),
        model_score=float(scored_row["model_score"]),
        risk_percentile=float(scored_row["risk_percentile"]),
        risk_tier=risk_tier,
        source=source[:80],
        scenario=scenario[:80] if scenario else None,
        payload=payload,
    )
    try:
        case = None
        if risk_tier in {"HIGH", "MEDIUM"}:
            case = Case(
                transaction_ref=transaction_ref,
                model_name=str(scored_row["model_name"]),
                model_score=float(scored_row["model_score"]),
                risk_percentile=float(scored_row["risk_percentile"]),
                risk_tier=risk_tier,
                amount=_safe_amount(payload),
                payload=payload,
            )
            session.add(case)
            session.flush()
            append_audit_event(
                session,
                case_id=case.id,
                actor="service:scoring-api",
                action="CASE_CREATED",
                details="Automatically queued by authenticated transaction scoring.",
            )
            event_record.case_id = case.id
        session.add(event_record)
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise DuplicateTransactionError("Transaction reference already exists.") from exc
    return event_record, case
