"""Persistence layer for incoming transaction events, investigation cases and audit events."""

from __future__ import annotations

import math
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sqlalchemy import (
    JSON,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    select,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker


class Base(DeclarativeBase):
    pass


class DuplicateTransactionError(ValueError):
    """Raised when an idempotency reference has already been processed."""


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
    audit_events: Mapped[list[AuditEvent]] = relationship(back_populates="case", cascade="all, delete-orphan")


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    actor: Mapped[str] = mapped_column(String(120), default="demo-user")
    action: Mapped[str] = mapped_column(String(80))
    details: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    case: Mapped[Case] = relationship(back_populates="audit_events")


class TransactionEvent(Base):
    """Append-only record of each transaction scored by the streaming endpoint."""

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


def make_engine(database_url: str):
    if database_url.startswith("sqlite:///"):
        db_path = database_url.removeprefix("sqlite:///")
        if db_path and db_path != ":memory":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        return create_engine(database_url, connect_args={"check_same_thread": False})
    return create_engine(database_url, pool_pre_ping=True)


def init_database(database_url: str):
    engine = make_engine(database_url)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def create_cases(session, scored_frame) -> int:
    """Create investigation cases from batch-scored data."""
    created = 0
    for row_index, row in scored_frame.iterrows():
        ref = str(row.get("transaction_id", row.get("TransactionID", f"batch-{row_index}")))
        exists = session.scalar(select(Case.id).where(Case.transaction_ref == ref))
        if exists:
            ref = f"{ref}-{datetime.now(UTC).timestamp()}"
        payload = _json_safe(row.to_dict())
        for key in ("model_score", "risk_percentile", "risk_tier", "model_name", "rank", "decision_threshold"):
            payload.pop(key, None)
        case = Case(
            transaction_ref=ref,
            model_name=str(row["model_name"]),
            model_score=float(row["model_score"]),
            risk_percentile=float(row["risk_percentile"]),
            risk_tier=str(row["risk_tier"]),
            amount=_safe_amount(payload),
            payload=payload,
        )
        case.audit_events.append(AuditEvent(action="CASE_CREATED", details="Transaction added to review queue."))
        session.add(case)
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
    """Persist a score and open a case for MEDIUM/HIGH transactions atomically."""
    if session.scalar(select(TransactionEvent.id).where(TransactionEvent.transaction_ref == transaction_ref)):
        raise DuplicateTransactionError(f"Transaction reference already exists: {transaction_ref}")

    payload = _json_safe(scored_row.get("payload", {}))
    risk_tier = str(scored_row["risk_tier"])
    event = TransactionEvent(
        transaction_ref=transaction_ref,
        model_name=str(scored_row["model_name"]),
        model_score=float(scored_row["model_score"]),
        risk_percentile=float(scored_row["risk_percentile"]),
        risk_tier=risk_tier,
        source=source[:80],
        scenario=scenario[:80] if scenario else None,
        payload=payload,
    )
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
        case.audit_events.append(
            AuditEvent(action="CASE_CREATED", details="Automatically queued by real-time risk scoring.")
        )
        session.add(case)
        session.flush()
        event.case_id = case.id

    session.add(event)
    session.commit()
    return event, case
