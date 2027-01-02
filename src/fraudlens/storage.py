"""Persistence for events, cases, local users and tamper-evident audit records."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import secrets
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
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
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    select,
    text,
)
from sqlalchemy import event as sqlalchemy_event
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

from fraudlens.data.sensitive import reject_prohibited_sensitive_columns

CURRENT_SCHEMA_REVISION = "0013_financial_investigations"


logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    pass


class DuplicateTransactionError(ValueError):
    """Raised when an idempotency reference has already been processed."""


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    slug: Mapped[str] = mapped_column(String(48), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))


class ProducerCredential(Base):
    __tablename__ = "producer_credentials"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ProducerAccessToken(Base):
    """Hashed, short-lived OAuth2 access token issued to one producer client."""

    __tablename__ = "producer_access_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    producer_id: Mapped[int] = mapped_column(ForeignKey("producer_credentials.id"), index=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    scopes: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ConsumedEventReceipt(Base):
    """Durable idempotency receipt for one Redis Stream consumer group."""

    __tablename__ = "consumed_event_receipts"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "consumer_group",
            "event_id",
            name="uq_consumed_event_receipt",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    consumer_group: Mapped[str] = mapped_column(String(80))
    event_id: Mapped[str] = mapped_column(String(36))
    event_type: Mapped[str] = mapped_column(String(80))
    payload_hash: Mapped[str] = mapped_column(String(64))
    processed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("oidc_issuer", "oidc_subject", name="uq_users_oidc_identity"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(32), index=True)
    tenant_id: Mapped[int | None] = mapped_column(ForeignKey("tenants.id"), nullable=True, index=True)
    oidc_issuer: Mapped[str | None] = mapped_column(String(255), nullable=True)
    oidc_subject: Mapped[str | None] = mapped_column(String(255), nullable=True)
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


class FinancialInvestigation(Base):
    """Tenant-scoped, immutable analysis snapshot with a mutable review lifecycle."""

    __tablename__ = "financial_investigations"
    __table_args__ = (
        Index("ix_financial_investigations_tenant_created", "tenant_id", "created_at"),
        Index("ix_financial_investigations_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    created_by_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    title: Mapped[str] = mapped_column(String(160))
    status: Mapped[str] = mapped_column(String(24), default="OPEN", index=True)
    source_filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    report_version: Mapped[str] = mapped_column(String(16))
    dataset_fingerprint_sha256: Mapped[str] = mapped_column(String(64), index=True)
    transaction_count: Mapped[int] = mapped_column(Integer)
    finding_count: Mapped[int] = mapped_column(Integer)
    report: Mapped[dict] = mapped_column(JSON)
    last_event_hash: Mapped[str] = mapped_column(String(64), default="0" * 64)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class FinancialInvestigationFinding(Base):
    """Persisted finding whose evidence is immutable while analyst disposition evolves."""

    __tablename__ = "financial_investigation_findings"
    __table_args__ = (
        UniqueConstraint(
            "investigation_id",
            "finding_key",
            name="uq_financial_investigation_finding",
        ),
        Index(
            "ix_financial_investigation_findings_tenant_status",
            "tenant_id",
            "status",
        ),
        Index(
            "ix_financial_investigation_findings_investigation_status",
            "investigation_id",
            "status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[str] = mapped_column(
        ForeignKey("financial_investigations.id", ondelete="RESTRICT"), index=True
    )
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    finding_key: Mapped[str] = mapped_column(String(40))
    code: Mapped[str] = mapped_column(String(80), index=True)
    category: Mapped[str] = mapped_column(String(24))
    severity: Mapped[str] = mapped_column(String(12))
    subject_type: Mapped[str] = mapped_column(String(24))
    subject_ref: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text)
    transaction_refs: Mapped[list] = mapped_column(JSON)
    evidence: Mapped[dict] = mapped_column(JSON)
    priority_score: Mapped[float] = mapped_column(Float)
    priority_band: Mapped[str] = mapped_column(String(12))
    status: Mapped[str] = mapped_column(String(24), default="UNREVIEWED", index=True)
    review_rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class FinancialInvestigationEvent(Base):
    """Append-only, hash-chained investigator activity for one investigation."""

    __tablename__ = "financial_investigation_events"
    __table_args__ = (
        UniqueConstraint("investigation_id", "sequence", name="uq_financial_investigation_event_sequence"),
        UniqueConstraint("event_hash", name="uq_financial_investigation_event_hash"),
        Index(
            "ix_financial_investigation_events_tenant_investigation",
            "tenant_id",
            "investigation_id",
            "sequence",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    investigation_id: Mapped[str] = mapped_column(
        ForeignKey("financial_investigations.id", ondelete="RESTRICT"), index=True
    )
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    sequence: Mapped[int] = mapped_column(Integer)
    actor_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    actor: Mapped[str] = mapped_column(String(120))
    action: Mapped[str] = mapped_column(String(60))
    details: Mapped[dict] = mapped_column(JSON)
    previous_hash: Mapped[str] = mapped_column(String(64))
    event_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )


class Case(Base):
    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    transaction_ref: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    tenant_id: Mapped[int | None] = mapped_column(ForeignKey("tenants.id"), nullable=True, index=True)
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
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "producer_id",
            "source_system",
            "source_record_id",
            name="uq_transaction_source_record",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    transaction_ref: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    tenant_id: Mapped[int | None] = mapped_column(ForeignKey("tenants.id"), nullable=True, index=True)
    producer_id: Mapped[str | None] = mapped_column(String(24), nullable=True, index=True)
    event_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    schema_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    source_system: Mapped[str | None] = mapped_column(String(80), nullable=True)
    source_record_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_version: Mapped[str | None] = mapped_column(String(80), nullable=True)
    source_key_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    provenance_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    provenance: Mapped[dict] = mapped_column(JSON, default=dict)
    model_name: Mapped[str] = mapped_column(String(80))
    model_score: Mapped[float] = mapped_column(Float)
    score_kind: Mapped[str] = mapped_column(String(40), default="uncalibrated_model_score")
    decision_threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    # The FK is created by Alembic revision 0009; keeping ORM metadata free
    # of this future-version reference preserves the immutable 0001 bootstrap snapshot.
    model_version_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    risk_percentile: Mapped[float] = mapped_column(Float)
    risk_tier: Mapped[str] = mapped_column(String(12), index=True)
    source: Mapped[str] = mapped_column(String(80), default="api")
    scenario: Mapped[str | None] = mapped_column(String(80), nullable=True)
    case_id: Mapped[int | None] = mapped_column(ForeignKey("cases.id"), nullable=True, index=True)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True)


class OutboxEvent(Base):
    """Durable notification committed atomically with the scored transaction."""

    __tablename__ = "outbox_events"
    __table_args__ = (
        Index("ix_outbox_tenant_status_available", "tenant_id", "status", "available_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    event_type: Mapped[str] = mapped_column(String(80), index=True)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True)
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_token: Mapped[str | None] = mapped_column(String(36), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)



class ModelVersion(Base):
    """Immutable, content-addressed signed model bundle registered for review."""

    __tablename__ = "model_versions"

    model_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    artifact_sha256: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    manifest_sha256: Mapped[str] = mapped_column(String(64))
    artifact_relative_path: Mapped[str] = mapped_column(String(512), unique=True)
    artifact_size_bytes: Mapped[int] = mapped_column(Integer)
    training_run_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dataset_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    feature_schema_version: Mapped[str] = mapped_column(String(32))
    champion_model: Mapped[str] = mapped_column(String(80))
    test_metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="CANDIDATE", index=True)
    registered_by_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    registration_reason: Mapped[str] = mapped_column(String(500))
    approved_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"), nullable=True, index=True
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )


class ModelDeployment(Base):
    """The single active model pointer for one serving environment."""

    __tablename__ = "model_deployments"

    environment: Mapped[str] = mapped_column(String(20), primary_key=True)
    active_model_version_id: Mapped[str | None] = mapped_column(
        ForeignKey("model_versions.model_version"), nullable=True
    )
    updated_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class ModelGovernanceEvent(Base):
    """Append-only, hash-chained model registration, approval and deployment event."""

    __tablename__ = "model_governance_events"
    __table_args__ = (Index("ix_model_governance_created", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    action: Mapped[str] = mapped_column(String(24), index=True)
    model_version_id: Mapped[str] = mapped_column(
        ForeignKey("model_versions.model_version"), index=True
    )
    actor_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    environment: Mapped[str | None] = mapped_column(String(20), nullable=True)
    previous_model_version_id: Mapped[str | None] = mapped_column(
        ForeignKey("model_versions.model_version"), nullable=True
    )
    new_model_version_id: Mapped[str | None] = mapped_column(
        ForeignKey("model_versions.model_version"), nullable=True
    )
    rationale: Mapped[str] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    previous_hash: Mapped[str] = mapped_column(String(64))
    event_hash: Mapped[str] = mapped_column(String(64))


class ModelGovernanceChainHead(Base):
    """Singleton head for the append-only model governance event hash chain."""

    __tablename__ = "model_governance_chain_head"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_hash: Mapped[str] = mapped_column(String(64), default="0" * 64)


class ModelShadowAssignment(Base):
    """Approved model explicitly assigned to shadow-score one serving environment."""

    __tablename__ = "model_shadow_assignments"

    environment: Mapped[str] = mapped_column(String(20), primary_key=True)
    model_version_id: Mapped[str] = mapped_column(
        ForeignKey("model_versions.model_version"), primary_key=True
    )
    active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    updated_by_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class ModelShadowPrediction(Base):
    """Immutable tenant-scoped challenger score or bounded shadow scoring failure."""

    __tablename__ = "model_shadow_predictions"
    __table_args__ = (
        UniqueConstraint("transaction_event_id", "model_version_id", name="uq_model_shadow_event_version"),
        Index("ix_shadow_prediction_tenant_model", "tenant_id", "model_version_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    transaction_event_id: Mapped[int] = mapped_column(
        ForeignKey("transaction_events.id", ondelete="RESTRICT"), index=True
    )
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    model_version_id: Mapped[str] = mapped_column(
        ForeignKey("model_versions.model_version"), index=True
    )
    prediction_status: Mapped[str] = mapped_column(String(12), default="SCORED")
    model_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    score_kind: Mapped[str] = mapped_column(String(40))
    decision_threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_tier: Mapped[str | None] = mapped_column(String(12), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )


class TransactionLabelEvent(Base):
    """Append-only adjudicated outcome; later revisions correct earlier labels."""

    __tablename__ = "transaction_label_events"
    __table_args__ = (
        UniqueConstraint("transaction_event_id", "revision", name="uq_transaction_label_revision"),
        Index("ix_transaction_label_tenant_event", "tenant_id", "transaction_event_id", "revision"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    transaction_event_id: Mapped[int] = mapped_column(
        ForeignKey("transaction_events.id", ondelete="RESTRICT"), index=True
    )
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="RESTRICT"), index=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    revision: Mapped[int] = mapped_column(Integer)
    label: Mapped[bool] = mapped_column(Boolean)
    label_code: Mapped[str] = mapped_column(String(24))
    actor_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    rationale: Mapped[str] = mapped_column(String(2000))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )


class ModelMonitoringRun(Base):
    """Immutable tenant-scoped snapshot of one scheduled matured-label evaluation."""

    __tablename__ = "model_monitoring_runs"
    __table_args__ = (
        Index("ix_monitoring_runs_tenant_environment_time", "tenant_id", "environment", "evaluated_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    environment: Mapped[str] = mapped_column(String(20), index=True)
    champion_model_version_id: Mapped[str | None] = mapped_column(
        ForeignKey("model_versions.model_version"), nullable=True, index=True
    )
    status: Mapped[str] = mapped_column(String(40), index=True)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    report: Mapped[dict] = mapped_column(JSON)
    report_sha256: Mapped[str] = mapped_column(String(64))
    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )


class ModelMonitoringAlert(Base):
    """Durable alert incident; repeated matching signals update one open incident."""

    __tablename__ = "model_monitoring_alerts"
    __table_args__ = (
        Index(
            "uq_monitoring_alert_active_incident",
            "tenant_id",
            "environment",
            "champion_model_version_id",
            "alert_code",
            unique=True,
            sqlite_where=text("status IN ('OPEN', 'ACKNOWLEDGED')"),
            postgresql_where=text("status IN ('OPEN', 'ACKNOWLEDGED')"),
        ),
        Index("ix_monitoring_alert_tenant_status", "tenant_id", "status", "last_seen_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    environment: Mapped[str] = mapped_column(String(20), index=True)
    champion_model_version_id: Mapped[str] = mapped_column(
        ForeignKey("model_versions.model_version"), index=True
    )
    alert_code: Mapped[str] = mapped_column(String(80))
    severity: Mapped[str] = mapped_column(String(12))
    status: Mapped[str] = mapped_column(String(20), default="OPEN", index=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1)
    latest_run_id: Mapped[str] = mapped_column(
        ForeignKey("model_monitoring_runs.id"), index=True
    )
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    acknowledged_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"), nullable=True
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    acknowledgement_rationale: Mapped[str | None] = mapped_column(String(500), nullable=True)
    resolved_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"), nullable=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    resolution_rationale: Mapped[str | None] = mapped_column(String(500), nullable=True)


class ModelMonitoringAlertEvent(Base):
    """Append-only incident lifecycle event for operational audit history."""

    __tablename__ = "model_monitoring_alert_events"
    __table_args__ = (
        Index("ix_monitoring_alert_events_tenant_alert", "tenant_id", "alert_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    alert_id: Mapped[int] = mapped_column(
        ForeignKey("model_monitoring_alerts.id", ondelete="RESTRICT"), index=True
    )
    run_id: Mapped[str | None] = mapped_column(
        ForeignKey("model_monitoring_runs.id"), nullable=True, index=True
    )
    action: Mapped[str] = mapped_column(String(20), index=True)
    actor_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"), nullable=True
    )
    rationale: Mapped[str] = mapped_column(String(500), default="")
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )


class ModelMonitoringNotification(Base):
    """Tenant-scoped webhook outbox; delivery is at-least-once with stable idempotency."""

    __tablename__ = "model_monitoring_notifications"
    __table_args__ = (
        UniqueConstraint("alert_id", "run_id", name="uq_monitoring_notification_alert_run"),
        Index("ix_monitoring_notifications_due", "tenant_id", "status", "available_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    alert_id: Mapped[int] = mapped_column(
        ForeignKey("model_monitoring_alerts.id", ondelete="RESTRICT"), index=True
    )
    run_id: Mapped[str] = mapped_column(ForeignKey("model_monitoring_runs.id"), index=True)
    payload: Mapped[dict] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(12), default="PENDING", index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    available_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_token: Mapped[str | None] = mapped_column(String(36), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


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


def _financial_investigation_event_digest(
    event_record: FinancialInvestigationEvent,
    previous_hash: str,
) -> str:
    """Hash canonical event content; the chain is tamper-evident, not an external anchor."""
    created_at = event_record.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=UTC)
    else:
        created_at = created_at.astimezone(UTC)
    payload = {
        "id": event_record.id,
        "sequence": event_record.sequence,
        "investigation_id": event_record.investigation_id,
        "tenant_id": event_record.tenant_id,
        "actor_user_id": event_record.actor_user_id,
        "actor": event_record.actor,
        "action": event_record.action,
        "details": _json_safe(event_record.details),
        "created_at": created_at.isoformat(),
        "previous_hash": previous_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def append_financial_investigation_event(
    session,
    *,
    investigation_id: str,
    tenant_id: int,
    actor_user_id: int | None,
    actor: str,
    action: str,
    details: dict,
) -> FinancialInvestigationEvent:
    """Append one immutable activity event and advance its per-investigation hash head."""
    investigation = session.scalar(
        select(FinancialInvestigation)
        .where(
            FinancialInvestigation.id == investigation_id,
            FinancialInvestigation.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    if investigation is None:
        raise ValueError("Investigation was not found in the active tenant.")
    previous_hash = investigation.last_event_hash
    previous_sequence = session.scalar(
        select(FinancialInvestigationEvent.sequence)
        .where(FinancialInvestigationEvent.investigation_id == investigation.id)
        .order_by(FinancialInvestigationEvent.sequence.desc())
        .limit(1)
    ) or 0
    event = FinancialInvestigationEvent(
        id=str(uuid.uuid4()),
        investigation_id=investigation.id,
        tenant_id=tenant_id,
        sequence=previous_sequence + 1,
        actor_user_id=actor_user_id,
        actor=actor[:120],
        action=action[:60],
        details=_json_safe(details),
        previous_hash=previous_hash,
        event_hash="0" * 64,
        created_at=datetime.now(UTC),
    )
    event.event_hash = _financial_investigation_event_digest(event, previous_hash)
    session.add(event)
    session.flush()
    investigation.last_event_hash = event.event_hash
    investigation.updated_at = datetime.now(UTC)
    session.flush()
    return event


def create_financial_investigation(
    session,
    *,
    tenant_id: int,
    created_by_user_id: int,
    actor: str,
    title: str,
    source_filename: str | None,
    report: dict,
) -> FinancialInvestigation:
    """Persist one report snapshot, its evidence-linked findings and creation event."""
    user = session.scalar(
        select(User).where(User.id == created_by_user_id, User.tenant_id == tenant_id, User.active.is_(True))
    )
    if user is None:
        raise ValueError("An active user in the same tenant is required to create an investigation.")
    if not isinstance(report, dict) or not isinstance(report.get("overview"), dict):
        raise ValueError("The supplied intelligence report is invalid.")
    fingerprint = str(report.get("dataset_fingerprint_sha256", "")).lower()
    if len(fingerprint) != 64 or any(char not in "0123456789abcdef" for char in fingerprint):
        raise ValueError("The report dataset fingerprint is invalid.")
    raw_findings = report.get("findings", [])
    if not isinstance(raw_findings, list) or len(raw_findings) > 250:
        raise ValueError("The report finding collection is invalid.")
    clean_title = " ".join(str(title).split())[:160]
    if not clean_title:
        raise ValueError("An investigation title is required.")
    clean_filename = str(source_filename).strip()[:255] if source_filename else None
    transaction_count = int(report["overview"].get("transaction_count", 0))
    if transaction_count < 1:
        raise ValueError("The report must include at least one transaction.")
    safe_report = _json_safe(report)
    investigation = FinancialInvestigation(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        created_by_user_id=created_by_user_id,
        title=clean_title,
        status="OPEN",
        source_filename=clean_filename,
        report_version=str(report.get("report_version", "1"))[:16],
        dataset_fingerprint_sha256=fingerprint,
        transaction_count=transaction_count,
        finding_count=len(raw_findings),
        report=safe_report,
        last_event_hash="0" * 64,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    session.add(investigation)
    session.flush()

    for item in raw_findings:
        finding_key = str(item.get("finding_id", "")).strip()[:40]
        if not finding_key:
            raise ValueError("A report finding is missing its stable finding identifier.")
        session.add(
            FinancialInvestigationFinding(
                investigation_id=investigation.id,
                tenant_id=tenant_id,
                finding_key=finding_key,
                code=str(item.get("code", "UNSPECIFIED"))[:80],
                category=str(item.get("category", "BEHAVIOURAL"))[:24],
                severity=str(item.get("severity", "medium"))[:12],
                subject_type=str(item.get("subject_type", "UNKNOWN"))[:24],
                subject_ref=str(item.get("subject_ref", "")),
                description=str(item.get("description", "")),
                transaction_refs=_json_safe(item.get("transaction_refs", [])),
                evidence=_json_safe(item.get("evidence", {})),
                priority_score=float(item.get("priority_score", 0.0)),
                priority_band=str(item.get("priority_band", "LOW"))[:12],
                status="UNREVIEWED",
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
        )
    session.flush()
    append_financial_investigation_event(
        session,
        investigation_id=investigation.id,
        tenant_id=tenant_id,
        actor_user_id=created_by_user_id,
        actor=actor,
        action="INVESTIGATION_CREATED",
        details={
            "title": clean_title,
            "dataset_fingerprint_sha256": fingerprint,
            "transaction_count": transaction_count,
            "finding_count": len(raw_findings),
        },
    )
    return investigation


def verify_financial_investigation_chain(
    session,
    *,
    investigation: FinancialInvestigation,
) -> bool:
    """Verify per-investigation event ordering, previous hashes and current chain head."""
    events = session.scalars(
        select(FinancialInvestigationEvent)
        .where(
            FinancialInvestigationEvent.investigation_id == investigation.id,
            FinancialInvestigationEvent.tenant_id == investigation.tenant_id,
        )
        .order_by(FinancialInvestigationEvent.sequence.asc())
    ).all()
    previous_hash = "0" * 64
    expected_sequence = 1
    for event in events:
        if event.sequence != expected_sequence or event.previous_hash != previous_hash:
            return False
        expected = _financial_investigation_event_digest(event, previous_hash)
        if not secrets.compare_digest(event.event_hash, expected):
            return False
        previous_hash = event.event_hash
        expected_sequence += 1
    return secrets.compare_digest(investigation.last_event_hash, previous_hash)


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



def append_transaction_label(
    session,
    *,
    transaction_event_id: int,
    case_id: int,
    tenant_id: int,
    actor_user_id: int,
    label_code: str,
    rationale: str,
) -> TransactionLabelEvent | None:
    """Append an adjudicated truth label or a correction to a prior label."""
    if label_code not in {"CONFIRMED_FRAUD", "FALSE_POSITIVE"}:
        raise ValueError("Unsupported adjudicated outcome label.")
    clean_reason = " ".join(rationale.split()) if isinstance(rationale, str) else ""
    if len(clean_reason) < 20:
        raise ValueError("An adjudication rationale of at least 20 characters is required.")
    event = session.scalar(
        select(TransactionEvent)
        .where(
            TransactionEvent.id == transaction_event_id,
            TransactionEvent.tenant_id == tenant_id,
            TransactionEvent.case_id == case_id,
        )
        .with_for_update()
    )
    case = session.scalar(
        select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id).with_for_update()
    )
    actor = session.get(User, actor_user_id)
    if event is None or case is None or actor is None or actor.tenant_id != tenant_id:
        raise ValueError("The transaction, case and adjudicating user must share the same tenant.")
    if case.status != label_code:
        raise ValueError("The case status must match the adjudicated outcome label.")
    latest = session.scalar(
        select(TransactionLabelEvent)
        .where(TransactionLabelEvent.transaction_event_id == transaction_event_id)
        .order_by(TransactionLabelEvent.revision.desc())
        .limit(1)
    )
    if latest is not None and latest.label_code == label_code:
        return None
    row = TransactionLabelEvent(
        transaction_event_id=transaction_event_id,
        case_id=case_id,
        tenant_id=tenant_id,
        revision=(latest.revision if latest is not None else 0) + 1,
        label=label_code == "CONFIRMED_FRAUD",
        label_code=label_code,
        actor_user_id=actor_user_id,
        rationale=clean_reason[:2000],
        created_at=datetime.now(UTC),
    )
    session.add(row)
    session.flush()
    return row


def _install_audit_guards(engine) -> None:
    """Install local SQLite append-only guards; PostgreSQL DDL is migration-owned."""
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
            "CREATE TRIGGER IF NOT EXISTS fraudlens_model_governance_no_update BEFORE UPDATE ON model_governance_events "
            "BEGIN SELECT RAISE(ABORT, 'model_governance_events are append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_model_governance_no_delete BEFORE DELETE ON model_governance_events "
            "BEGIN SELECT RAISE(ABORT, 'model_governance_events are append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_model_versions_insert_guard\nBEFORE INSERT ON model_versions\nWHEN NEW.status IS NOT 'CANDIDATE' OR NEW.approved_by_user_id IS NOT NULL OR NEW.approved_at IS NOT NULL\nBEGIN SELECT RAISE(ABORT, 'model versions must be registered as unapproved candidates'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_model_versions_update_guard\nBEFORE UPDATE ON model_versions\nWHEN NEW.model_version IS NOT OLD.model_version\n OR NEW.artifact_sha256 IS NOT OLD.artifact_sha256\n OR NEW.manifest_sha256 IS NOT OLD.manifest_sha256\n OR NEW.artifact_relative_path IS NOT OLD.artifact_relative_path\n OR NEW.artifact_size_bytes IS NOT OLD.artifact_size_bytes\n OR NEW.training_run_id IS NOT OLD.training_run_id\n OR NEW.dataset_sha256 IS NOT OLD.dataset_sha256\n OR NEW.feature_schema_version IS NOT OLD.feature_schema_version\n OR NEW.champion_model IS NOT OLD.champion_model\n OR NEW.test_metrics IS NOT OLD.test_metrics\n OR NEW.registered_by_user_id IS NOT OLD.registered_by_user_id\n OR NEW.registration_reason IS NOT OLD.registration_reason\n OR NEW.created_at IS NOT OLD.created_at\n OR OLD.status IS NOT 'CANDIDATE'\n OR (NEW.status IS NOT 'APPROVED' AND NEW.status IS NOT 'REJECTED')\n OR (NEW.status = 'APPROVED' AND (\n      NEW.approved_by_user_id IS NULL OR NEW.approved_at IS NULL\n      OR NOT EXISTS (\n          SELECT 1 FROM model_governance_events\n          WHERE model_version_id = NEW.model_version\n            AND action = 'APPROVE'\n            AND actor_user_id = NEW.approved_by_user_id\n      )\n ))\n OR (NEW.status = 'REJECTED' AND (\n      NEW.approved_by_user_id IS NOT NULL OR NEW.approved_at IS NOT NULL\n      OR NOT EXISTS (\n          SELECT 1 FROM model_governance_events\n          WHERE model_version_id = NEW.model_version AND action = 'REJECT'\n      )\n ))\nBEGIN SELECT RAISE(ABORT, 'model version metadata is immutable and status transitions require an audit event'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_model_versions_no_delete\nBEFORE DELETE ON model_versions\nBEGIN SELECT RAISE(ABORT, 'registered model versions cannot be deleted'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_model_deployments_insert_guard\nBEFORE INSERT ON model_deployments\nWHEN NEW.active_model_version_id IS NOT NULL\n AND (\n      NOT EXISTS (SELECT 1 FROM model_versions\n                  WHERE model_version = NEW.active_model_version_id AND status = 'APPROVED')\n      OR NOT EXISTS (SELECT 1 FROM model_governance_events\n                     WHERE model_version_id = NEW.active_model_version_id\n                       AND new_model_version_id = NEW.active_model_version_id\n                       AND environment = NEW.environment\n                       AND actor_user_id = NEW.updated_by_user_id\n                       AND action IN ('BOOTSTRAP', 'PROMOTE', 'ROLLBACK'))\n )\nBEGIN SELECT RAISE(ABORT, 'active model deployments require an approved model and a matching governance event'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_model_deployments_update_guard\nBEFORE UPDATE ON model_deployments\nWHEN NEW.environment IS NOT OLD.environment\n OR NEW.active_model_version_id IS NULL\n OR NEW.active_model_version_id IS OLD.active_model_version_id\n OR NOT EXISTS (SELECT 1 FROM model_versions\n                WHERE model_version = NEW.active_model_version_id AND status = 'APPROVED')\n OR NOT EXISTS (SELECT 1 FROM model_governance_events\n                WHERE model_version_id = NEW.active_model_version_id\n                  AND new_model_version_id = NEW.active_model_version_id\n                  AND environment = NEW.environment\n                  AND actor_user_id = NEW.updated_by_user_id\n                  AND action IN ('BOOTSTRAP', 'PROMOTE', 'ROLLBACK'))\nBEGIN SELECT RAISE(ABORT, 'model deployment changes require an approved model and matching governance event'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_model_deployments_no_delete\nBEFORE DELETE ON model_deployments\nBEGIN SELECT RAISE(ABORT, 'model deployment records cannot be deleted'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_model_governance_head_insert_guard\nBEFORE INSERT ON model_governance_chain_head\nWHEN NEW.id IS NOT 1 OR NEW.event_hash IS NOT '0000000000000000000000000000000000000000000000000000000000000000'\nBEGIN SELECT RAISE(ABORT, 'model governance chain head must start at the zero hash'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_model_governance_head_update_guard\nBEFORE UPDATE ON model_governance_chain_head\nWHEN NEW.id IS NOT OLD.id\n OR NOT EXISTS (SELECT 1 FROM model_governance_events WHERE event_hash = NEW.event_hash)\nBEGIN SELECT RAISE(ABORT, 'model governance chain head must reference a persisted event'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_predictions_insert_guard\nBEFORE INSERT ON model_shadow_predictions\nWHEN NOT EXISTS (\n SELECT 1 FROM transaction_events e JOIN model_versions v ON v.model_version=NEW.model_version_id\n WHERE e.id=NEW.transaction_event_id AND e.tenant_id=NEW.tenant_id AND v.status='APPROVED'\n) OR NEW.prediction_status NOT IN ('SCORED','ERROR')\n OR (NEW.prediction_status='SCORED' AND NEW.model_score IS NULL)\n OR (NEW.prediction_status='ERROR' AND NEW.error_code IS NULL)\nBEGIN SELECT RAISE(ABORT,'shadow prediction requires matching tenant event and approved model'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_predictions_no_update\nBEFORE UPDATE ON model_shadow_predictions\nBEGIN SELECT RAISE(ABORT,'model_shadow_predictions are append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_predictions_no_delete\nBEFORE DELETE ON model_shadow_predictions\nBEGIN SELECT RAISE(ABORT,'model_shadow_predictions are append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_label_events_insert_guard\nBEFORE INSERT ON transaction_label_events\nWHEN NEW.revision != (\n SELECT COALESCE(MAX(revision),0)+1 FROM transaction_label_events\n WHERE transaction_event_id=NEW.transaction_event_id\n) OR NOT EXISTS (\n SELECT 1 FROM transaction_events e\n JOIN cases c ON c.id=NEW.case_id\n JOIN users u ON u.id=NEW.actor_user_id\n WHERE e.id=NEW.transaction_event_id AND e.case_id=NEW.case_id\n AND e.tenant_id=NEW.tenant_id AND c.tenant_id=NEW.tenant_id\n AND c.status=NEW.label_code AND u.tenant_id=NEW.tenant_id\n AND u.role IN ('senior_investigator','security_admin')\n AND NEW.rationale IS NOT NULL AND length(trim(NEW.rationale))>=20\n AND ((NEW.label_code='CONFIRMED_FRAUD' AND NEW.label=1)\n OR (NEW.label_code='FALSE_POSITIVE' AND NEW.label=0))\n)\nBEGIN SELECT RAISE(ABORT,'adjudicated label does not match tenant, case, actor or revision'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_label_events_no_update\nBEFORE UPDATE ON transaction_label_events\nBEGIN SELECT RAISE(ABORT,'transaction_label_events are append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_label_events_no_delete\nBEFORE DELETE ON transaction_label_events\nBEGIN SELECT RAISE(ABORT,'transaction_label_events are append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_assignments_insert_guard\nBEFORE INSERT ON model_shadow_assignments\nWHEN NEW.active IS NOT 1\n OR NOT EXISTS (SELECT 1 FROM model_versions WHERE model_version=NEW.model_version_id AND status='APPROVED')\n OR EXISTS (SELECT 1 FROM model_deployments WHERE environment=NEW.environment AND active_model_version_id=NEW.model_version_id)\n OR NOT EXISTS (SELECT 1 FROM model_governance_events WHERE model_version_id=NEW.model_version_id AND environment=NEW.environment AND actor_user_id=NEW.updated_by_user_id AND action='SHADOW_START')\nBEGIN SELECT RAISE(ABORT,'shadow assignment requires approved model and audit event'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_assignments_update_guard\nBEFORE UPDATE ON model_shadow_assignments\nWHEN NEW.environment IS NOT OLD.environment OR NEW.model_version_id IS NOT OLD.model_version_id\n OR NEW.active IS OLD.active\n OR NOT EXISTS (SELECT 1 FROM model_versions WHERE model_version=NEW.model_version_id AND status='APPROVED')\n OR (NEW.active=1 AND EXISTS (SELECT 1 FROM model_deployments WHERE environment=NEW.environment AND active_model_version_id=NEW.model_version_id))\n OR NOT EXISTS (SELECT 1 FROM model_governance_events WHERE model_version_id=NEW.model_version_id AND environment=NEW.environment AND actor_user_id=NEW.updated_by_user_id AND action=CASE WHEN NEW.active=1 THEN 'SHADOW_START' ELSE 'SHADOW_STOP' END)\nBEGIN SELECT RAISE(ABORT,'shadow assignment change requires approved model and audit event'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_assignments_no_delete\nBEFORE DELETE ON model_shadow_assignments\nBEGIN SELECT RAISE(ABORT,'model shadow assignments cannot be deleted'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_predictions_insert_guard\nBEFORE INSERT ON model_shadow_predictions\nWHEN NOT EXISTS (\n SELECT 1 FROM transaction_events e JOIN model_versions v ON v.model_version=NEW.model_version_id\n WHERE e.id=NEW.transaction_event_id AND e.tenant_id=NEW.tenant_id AND v.status='APPROVED'\n) OR NEW.prediction_status NOT IN ('SCORED','ERROR')\n OR (NEW.prediction_status='SCORED' AND NEW.model_score IS NULL)\n OR (NEW.prediction_status='ERROR' AND NEW.error_code IS NULL)\nBEGIN SELECT RAISE(ABORT,'shadow prediction requires matching tenant event and approved model'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_predictions_no_update\nBEFORE UPDATE ON model_shadow_predictions\nBEGIN SELECT RAISE(ABORT,'model_shadow_predictions are append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_predictions_no_delete\nBEFORE DELETE ON model_shadow_predictions\nBEGIN SELECT RAISE(ABORT,'model_shadow_predictions are append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_label_events_insert_guard\nBEFORE INSERT ON transaction_label_events\nWHEN NEW.revision != (\n SELECT COALESCE(MAX(revision),0)+1 FROM transaction_label_events\n WHERE transaction_event_id=NEW.transaction_event_id\n) OR NOT EXISTS (\n SELECT 1 FROM transaction_events e\n JOIN cases c ON c.id=NEW.case_id\n JOIN users u ON u.id=NEW.actor_user_id\n WHERE e.id=NEW.transaction_event_id AND e.case_id=NEW.case_id\n AND e.tenant_id=NEW.tenant_id AND c.tenant_id=NEW.tenant_id\n AND c.status=NEW.label_code AND u.tenant_id=NEW.tenant_id\n AND u.role IN ('senior_investigator','security_admin')\n AND NEW.rationale IS NOT NULL AND length(trim(NEW.rationale))>=20\n AND ((NEW.label_code='CONFIRMED_FRAUD' AND NEW.label=1)\n OR (NEW.label_code='FALSE_POSITIVE' AND NEW.label=0))\n)\nBEGIN SELECT RAISE(ABORT,'adjudicated label does not match tenant, case, actor or revision'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_label_events_no_update\nBEFORE UPDATE ON transaction_label_events\nBEGIN SELECT RAISE(ABORT,'transaction_label_events are append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_label_events_no_delete\nBEFORE DELETE ON transaction_label_events\nBEGIN SELECT RAISE(ABORT,'transaction_label_events are append-only'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_assignments_insert_guard\nBEFORE INSERT ON model_shadow_assignments\nWHEN NEW.active IS NOT 1\n OR NOT EXISTS (SELECT 1 FROM model_versions WHERE model_version=NEW.model_version_id AND status='APPROVED')\n OR EXISTS (SELECT 1 FROM model_deployments WHERE environment=NEW.environment AND active_model_version_id=NEW.model_version_id)\n OR NOT EXISTS (SELECT 1 FROM model_governance_events WHERE model_version_id=NEW.model_version_id AND environment=NEW.environment AND actor_user_id=NEW.updated_by_user_id AND action='SHADOW_START')\nBEGIN SELECT RAISE(ABORT,'shadow assignment requires approved model and audit event'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_assignments_update_guard\nBEFORE UPDATE ON model_shadow_assignments\nWHEN NEW.environment IS NOT OLD.environment OR NEW.model_version_id IS NOT OLD.model_version_id\n OR NEW.active IS OLD.active\n OR NOT EXISTS (SELECT 1 FROM model_versions WHERE model_version=NEW.model_version_id AND status='APPROVED')\n OR (NEW.active=1 AND EXISTS (SELECT 1 FROM model_deployments WHERE environment=NEW.environment AND active_model_version_id=NEW.model_version_id))\n OR NOT EXISTS (SELECT 1 FROM model_governance_events WHERE model_version_id=NEW.model_version_id AND environment=NEW.environment AND actor_user_id=NEW.updated_by_user_id AND action=CASE WHEN NEW.active=1 THEN 'SHADOW_START' ELSE 'SHADOW_STOP' END)\nBEGIN SELECT RAISE(ABORT,'shadow assignment change requires approved model and audit event'); END",
            "CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_assignments_no_delete\nBEFORE DELETE ON model_shadow_assignments\nBEGIN SELECT RAISE(ABORT,'model shadow assignments cannot be deleted'); END",
        ]
        # Keep the local SQLite initializer aligned with Alembic revisions 0010–0011.
        statements.extend([
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_governance_evidence_insert_guard
            BEFORE INSERT ON model_governance_events
            WHEN NEW.action = 'EVIDENCE_RECORDED'
             AND (
                NOT json_valid(NEW.rationale)
                OR NOT EXISTS (
                    SELECT 1
                    FROM model_versions v
                    JOIN model_deployments d
                      ON d.environment = NEW.environment
                     AND d.active_model_version_id = NEW.previous_model_version_id
                    JOIN model_shadow_assignments a
                      ON a.environment = NEW.environment
                     AND a.model_version_id = NEW.model_version_id
                     AND a.active = 1
                    JOIN users u ON u.id = NEW.actor_user_id
                    WHERE v.model_version = NEW.model_version_id
                      AND v.status = 'APPROVED'
                      AND NEW.environment IS NOT NULL
                      AND NEW.previous_model_version_id IS NOT NULL
                      AND NEW.previous_model_version_id != NEW.model_version_id
                      AND u.role = 'platform_ml_engineer'
                      AND json_type(NEW.rationale) = 'object'
                      AND json_extract(NEW.rationale, '$.gate') = 'ELIGIBLE_FOR_HUMAN_REVIEW'
                      AND json_extract(NEW.rationale, '$.calibrated') = 1
                      AND length(json_extract(NEW.rationale, '$.cohort_sha256')) = 64
                      AND json_extract(NEW.rationale, '$.cohort_sha256') NOT GLOB '*[^0-9a-f]*'
                      AND length(json_extract(NEW.rationale, '$.report_sha256')) = 64
                      AND json_extract(NEW.rationale, '$.report_sha256') NOT GLOB '*[^0-9a-f]*'
                      AND CAST(json_extract(NEW.rationale, '$.labeled_count') AS INTEGER) >= 500
                      AND CAST(json_extract(NEW.rationale, '$.positive_count') AS INTEGER) >= 25
                      AND CAST(json_extract(NEW.rationale, '$.negative_count') AS INTEGER) >= 25
                      AND CAST(json_extract(NEW.rationale, '$.paired_coverage') AS REAL) >= 0.95
                      AND CAST(json_extract(NEW.rationale, '$.paired_coverage') AS REAL) <= 1.0
                      AND CAST(json_extract(NEW.rationale, '$.average_precision_delta') AS REAL) >= -0.01
                      AND CAST(json_extract(NEW.rationale, '$.average_precision_delta') AS REAL) <= 1.0
                      AND CAST(json_extract(NEW.rationale, '$.brier_score_delta') AS REAL) >= -1.0
                      AND CAST(json_extract(NEW.rationale, '$.brier_score_delta') AS REAL) <= 0.005
                      AND julianday(json_extract(NEW.rationale, '$.evaluated_at')) >= julianday('now', '-14 days')
                      AND julianday(json_extract(NEW.rationale, '$.evaluated_at')) <= julianday('now', '+1 minute')
                      AND julianday(json_extract(NEW.rationale, '$.expires_at')) > julianday('now')
                      AND julianday(json_extract(NEW.rationale, '$.expires_at'))
                          <= julianday(json_extract(NEW.rationale, '$.evaluated_at')) + 14.0
                )
             )
            BEGIN SELECT RAISE(ABORT, 'promotion evidence must be eligible, fresh and tied to the active champion and shadow candidate'); END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_governance_promote_insert_guard
            BEFORE INSERT ON model_governance_events
            WHEN NEW.action = 'PROMOTE'
             AND (
                substr(NEW.rationale, 1, 10) != '[evidence:'
                OR instr(NEW.rationale, '] ') <= 10
                OR NOT EXISTS (
                    SELECT 1
                    FROM model_governance_events e
                    JOIN model_deployments d
                      ON d.environment = NEW.environment
                     AND d.active_model_version_id = NEW.previous_model_version_id
                    JOIN model_versions v
                      ON v.model_version = NEW.model_version_id AND v.status = 'APPROVED'
                    JOIN users u ON u.id = NEW.actor_user_id
                    WHERE e.id = CAST(substr(NEW.rationale, 11, instr(NEW.rationale, ']') - 11) AS INTEGER)
                      AND e.action = 'EVIDENCE_RECORDED'
                      AND e.model_version_id = NEW.model_version_id
                      AND e.previous_model_version_id = NEW.previous_model_version_id
                      AND e.environment = NEW.environment
                      AND e.actor_user_id != NEW.actor_user_id
                      AND u.role = 'platform_security_admin'
                      AND json_valid(e.rationale)
                      AND json_extract(e.rationale, '$.gate') = 'ELIGIBLE_FOR_HUMAN_REVIEW'
                      AND json_extract(e.rationale, '$.calibrated') = 1
                      AND length(json_extract(e.rationale, '$.cohort_sha256')) = 64
                      AND json_extract(e.rationale, '$.cohort_sha256') NOT GLOB '*[^0-9a-f]*'
                      AND length(json_extract(e.rationale, '$.report_sha256')) = 64
                      AND json_extract(e.rationale, '$.report_sha256') NOT GLOB '*[^0-9a-f]*'
                      AND CAST(json_extract(e.rationale, '$.labeled_count') AS INTEGER) >= 500
                      AND CAST(json_extract(e.rationale, '$.positive_count') AS INTEGER) >= 25
                      AND CAST(json_extract(e.rationale, '$.negative_count') AS INTEGER) >= 25
                      AND CAST(json_extract(e.rationale, '$.paired_coverage') AS REAL) >= 0.95
                      AND CAST(json_extract(e.rationale, '$.average_precision_delta') AS REAL) >= -0.01
                      AND CAST(json_extract(e.rationale, '$.brier_score_delta') AS REAL) <= 0.005
                      AND julianday(json_extract(e.rationale, '$.evaluated_at')) >= julianday('now', '-14 days')
                      AND julianday(json_extract(e.rationale, '$.evaluated_at')) <= julianday('now', '+1 minute')
                      AND julianday(json_extract(e.rationale, '$.expires_at')) > julianday('now')
                )
             )
            BEGIN SELECT RAISE(ABORT, 'model promotion requires current independent eligible evidence'); END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_governance_bootstrap_insert_guard
            BEFORE INSERT ON model_governance_events
            WHEN NEW.action = 'BOOTSTRAP'
             AND (
                NEW.previous_model_version_id IS NOT NULL
                OR NOT EXISTS (
                    SELECT 1 FROM model_versions v
                    JOIN users u ON u.id = NEW.actor_user_id
                    WHERE v.model_version = NEW.model_version_id
                      AND v.status = 'APPROVED'
                      AND u.role = 'platform_security_admin'
                )
                OR EXISTS (
                    SELECT 1 FROM model_deployments
                    WHERE environment = NEW.environment
                      AND active_model_version_id IS NOT NULL
                )
             )
            BEGIN SELECT RAISE(ABORT, 'bootstrap deployment is permitted only for the first approved model'); END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_governance_bootstrap_metrics_guard
            BEFORE INSERT ON model_governance_events
            WHEN NEW.action = 'BOOTSTRAP'
             AND NOT EXISTS (
                SELECT 1
                FROM model_versions v
                WHERE v.model_version = NEW.model_version_id
                  AND v.status = 'APPROVED'
                  AND json_valid(v.test_metrics)
                  AND json_type(v.test_metrics) = 'object'
                  AND EXISTS (
                    SELECT 1
                    FROM json_each(v.test_metrics) metric
                    WHERE metric.key = v.champion_model
                      AND json_type(metric.value) = 'object'
                      AND json_type(metric.value, '$.average_precision') IN ('integer', 'real')
                      AND json_type(metric.value, '$.roc_auc') IN ('integer', 'real')
                      AND json_type(metric.value, '$.brier_score') IN ('integer', 'real')
                      AND json_type(metric.value, '$.log_loss') IN ('integer', 'real')
                      AND CAST(json_extract(metric.value, '$.average_precision') AS REAL) BETWEEN 0 AND 1
                      AND CAST(json_extract(metric.value, '$.roc_auc') AS REAL) BETWEEN 0 AND 1
                      AND CAST(json_extract(metric.value, '$.brier_score') AS REAL) BETWEEN 0 AND 1
                      AND CAST(json_extract(metric.value, '$.log_loss') AS REAL) >= 0
                  )
             )
            BEGIN SELECT RAISE(ABORT, 'bootstrap requires signed held-out AP, ROC-AUC, Brier and log-loss metrics'); END
            """,
            "DROP TRIGGER IF EXISTS fraudlens_governance_rollback_insert_guard",
            """
            CREATE TRIGGER fraudlens_governance_rollback_insert_guard
            BEFORE INSERT ON model_governance_events
            WHEN NEW.action = 'ROLLBACK'
             AND (
                NOT EXISTS (
                    SELECT 1 FROM users WHERE id = NEW.actor_user_id AND role = 'platform_security_admin'
                )
                OR NEW.environment IS NULL
                OR NEW.previous_model_version_id IS NULL
                OR NEW.previous_model_version_id = NEW.model_version_id
                OR NOT EXISTS (
                    SELECT 1 FROM model_deployments
                    WHERE environment = NEW.environment
                      AND active_model_version_id = NEW.previous_model_version_id
                )
                OR NOT EXISTS (
                    SELECT 1 FROM model_versions
                    WHERE model_version = NEW.model_version_id AND status = 'APPROVED'
                )
                OR NOT EXISTS (
                    SELECT 1 FROM model_governance_events
                    WHERE new_model_version_id = NEW.model_version_id
                      AND environment = NEW.environment
                      AND action IN ('BOOTSTRAP', 'PROMOTE', 'ROLLBACK')
                )
             )
            BEGIN SELECT RAISE(ABORT, 'rollback requires a previously deployed approved model and an active predecessor in the same environment'); END
            """,
            "DROP TRIGGER IF EXISTS fraudlens_model_deployments_insert_guard",
            """
            CREATE TRIGGER fraudlens_model_deployments_insert_guard
            BEFORE INSERT ON model_deployments
            WHEN NEW.active_model_version_id IS NOT NULL
             AND (
                NOT EXISTS (SELECT 1 FROM model_versions
                            WHERE model_version = NEW.active_model_version_id AND status = 'APPROVED')
                OR NOT EXISTS (
                    SELECT 1 FROM model_governance_events
                    WHERE model_version_id = NEW.active_model_version_id
                      AND new_model_version_id = NEW.active_model_version_id
                      AND environment = NEW.environment
                      AND actor_user_id = NEW.updated_by_user_id
                      AND previous_model_version_id IS NULL
                      AND action = 'BOOTSTRAP'
                )
             )
            BEGIN SELECT RAISE(ABORT, 'initial model deployment requires a bootstrap governance event'); END
            """,
            "DROP TRIGGER IF EXISTS fraudlens_model_deployments_update_guard",
            """
            CREATE TRIGGER fraudlens_model_deployments_update_guard
            BEFORE UPDATE ON model_deployments
            WHEN NEW.environment IS NOT OLD.environment
             OR NEW.active_model_version_id IS NULL
             OR NEW.active_model_version_id IS OLD.active_model_version_id
             OR NOT EXISTS (SELECT 1 FROM model_versions
                            WHERE model_version = NEW.active_model_version_id AND status = 'APPROVED')
             OR NOT EXISTS (
                SELECT 1 FROM model_governance_events
                WHERE model_version_id = NEW.active_model_version_id
                  AND new_model_version_id = NEW.active_model_version_id
                  AND environment = NEW.environment
                  AND actor_user_id = NEW.updated_by_user_id
                  AND previous_model_version_id IS OLD.active_model_version_id
                  AND action IN ('PROMOTE', 'ROLLBACK', 'BOOTSTRAP')
             )
            BEGIN SELECT RAISE(ABORT, 'model deployment changes require an exact matching governance event'); END
            """,
        ])
        statements.extend([
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_runs_no_update
            BEFORE UPDATE ON model_monitoring_runs
            BEGIN SELECT RAISE(ABORT, 'model_monitoring_runs are immutable snapshots'); END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_runs_no_delete
            BEFORE DELETE ON model_monitoring_runs
            BEGIN SELECT RAISE(ABORT, 'model_monitoring_runs are immutable snapshots'); END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_alert_events_insert_guard
            BEFORE INSERT ON model_monitoring_alert_events
            WHEN NOT EXISTS (
                SELECT 1 FROM model_monitoring_alerts a
                WHERE a.id = NEW.alert_id AND a.tenant_id = NEW.tenant_id
            )
             OR (NEW.run_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM model_monitoring_runs r
                WHERE r.id = NEW.run_id AND r.tenant_id = NEW.tenant_id
            ))
             OR (NEW.action IN ('ACKNOWLEDGED', 'RESOLVED') AND (
                NEW.actor_user_id IS NULL
                OR NEW.run_id IS NOT NULL
                OR NEW.rationale IS NULL
                OR length(trim(NEW.rationale)) < 20
                OR NOT EXISTS (
                    SELECT 1 FROM users u
                    WHERE u.id = NEW.actor_user_id
                      AND u.role IN ('platform_ml_engineer', 'platform_security_admin')
                )
            ))
             OR (NEW.action IN ('OPENED', 'REPEATED') AND (
                NEW.actor_user_id IS NOT NULL OR NEW.run_id IS NULL
             ))
             OR (NEW.action IN ('OPENED', 'REPEATED') AND NOT EXISTS (
                SELECT 1 FROM model_monitoring_alerts a
                JOIN model_monitoring_runs r ON r.id = NEW.run_id
                WHERE a.id = NEW.alert_id AND a.tenant_id = NEW.tenant_id
                                    AND r.tenant_id = NEW.tenant_id
                  AND r.environment = a.environment
                  AND r.champion_model_version_id IS a.champion_model_version_id
             ))
             OR NEW.action NOT IN ('OPENED', 'REPEATED', 'ACKNOWLEDGED', 'RESOLVED')
            BEGIN SELECT RAISE(ABORT, 'monitoring alert event has invalid tenant, actor or lifecycle evidence'); END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_alert_events_no_update
            BEFORE UPDATE ON model_monitoring_alert_events
            BEGIN SELECT RAISE(ABORT, 'model_monitoring_alert_events are append-only'); END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_alert_events_no_delete
            BEFORE DELETE ON model_monitoring_alert_events
            BEGIN SELECT RAISE(ABORT, 'model_monitoring_alert_events are append-only'); END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_alert_insert_guard
            BEFORE INSERT ON model_monitoring_alerts
            WHEN NEW.status IS NOT 'OPEN'
             OR NEW.occurrence_count != 1
             OR NEW.acknowledged_by_user_id IS NOT NULL
             OR NEW.acknowledged_at IS NOT NULL
             OR NEW.acknowledgement_rationale IS NOT NULL
             OR NEW.resolved_by_user_id IS NOT NULL
             OR NEW.resolved_at IS NOT NULL
             OR NEW.resolution_rationale IS NOT NULL
             OR NOT EXISTS (
                SELECT 1 FROM model_monitoring_runs r
                WHERE r.id = NEW.latest_run_id
                  AND r.tenant_id = NEW.tenant_id
                  AND r.environment = NEW.environment
                  AND r.champion_model_version_id IS NEW.champion_model_version_id
             )
            BEGIN SELECT RAISE(ABORT, 'monitoring alert must start open and reference a same-tenant same-champion run'); END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_alert_update_guard
            BEFORE UPDATE ON model_monitoring_alerts
            WHEN NEW.id IS NOT OLD.id
             OR NEW.tenant_id IS NOT OLD.tenant_id
             OR NEW.environment IS NOT OLD.environment
             OR NEW.champion_model_version_id IS NOT OLD.champion_model_version_id
             OR NEW.alert_code IS NOT OLD.alert_code
             OR NEW.severity IS NOT OLD.severity
             OR NEW.first_seen_at IS NOT OLD.first_seen_at
             OR (
                (
                    NEW.latest_run_id IS NOT OLD.latest_run_id
                    OR NEW.details IS NOT OLD.details
                    OR NEW.occurrence_count != OLD.occurrence_count
                    OR NEW.last_seen_at IS NOT OLD.last_seen_at
                )
                AND (
                    NEW.latest_run_id IS OLD.latest_run_id
                    OR NEW.occurrence_count != OLD.occurrence_count + 1
                    OR NOT EXISTS (
                        SELECT 1 FROM model_monitoring_alert_events e
                        WHERE e.alert_id = OLD.id
                          AND e.tenant_id = OLD.tenant_id
                          AND e.action = 'REPEATED'
                          AND e.run_id = NEW.latest_run_id
                          AND e.actor_user_id IS NULL
                    )
                )
             )
             OR (
                NEW.status IS NOT OLD.status
                AND NOT (
                    OLD.status = 'OPEN' AND NEW.status = 'ACKNOWLEDGED'
                    AND NEW.acknowledged_by_user_id IS NOT NULL
                    AND NEW.acknowledged_at IS NOT NULL
                    AND NEW.acknowledgement_rationale IS NOT NULL
                    AND EXISTS (
                        SELECT 1 FROM model_monitoring_alert_events e
                        WHERE e.alert_id = OLD.id AND e.tenant_id = OLD.tenant_id
                          AND e.action = 'ACKNOWLEDGED'
                          AND e.actor_user_id = NEW.acknowledged_by_user_id
                          AND e.rationale = NEW.acknowledgement_rationale
                    )
                )
                AND NOT (
                    OLD.status = 'ACKNOWLEDGED' AND NEW.status = 'RESOLVED'
                    AND NEW.resolved_by_user_id IS NOT NULL
                    AND NEW.resolved_at IS NOT NULL
                    AND NEW.resolution_rationale IS NOT NULL
                    AND EXISTS (
                        SELECT 1 FROM model_monitoring_alert_events e
                        WHERE e.alert_id = OLD.id AND e.tenant_id = OLD.tenant_id
                          AND e.action = 'RESOLVED'
                          AND e.actor_user_id = NEW.resolved_by_user_id
                          AND e.rationale = NEW.resolution_rationale
                    )
                )
             )
             OR (
                NEW.status IS OLD.status
                AND (
                    NEW.acknowledged_by_user_id IS NOT OLD.acknowledged_by_user_id
                    OR NEW.acknowledged_at IS NOT OLD.acknowledged_at
                    OR NEW.acknowledgement_rationale IS NOT OLD.acknowledgement_rationale
                    OR NEW.resolved_by_user_id IS NOT OLD.resolved_by_user_id
                    OR NEW.resolved_at IS NOT OLD.resolved_at
                    OR NEW.resolution_rationale IS NOT OLD.resolution_rationale
                )
             )
             OR NEW.status NOT IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED')
             OR NEW.occurrence_count < OLD.occurrence_count
             OR NEW.last_seen_at < OLD.last_seen_at
             OR NOT EXISTS (
                SELECT 1 FROM model_monitoring_runs r
                WHERE r.id = NEW.latest_run_id
                  AND r.tenant_id = NEW.tenant_id
                  AND r.environment = NEW.environment
                  AND r.champion_model_version_id IS NEW.champion_model_version_id
             )
            BEGIN SELECT RAISE(ABORT, 'monitoring alert changes require an audited lifecycle transition'); END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_notifications_insert_guard
            BEFORE INSERT ON model_monitoring_notifications
            WHEN NEW.status IS NOT 'PENDING'
             OR NEW.attempts != 0
             OR NEW.lease_until IS NOT NULL
             OR NEW.lease_token IS NOT NULL
             OR NEW.sent_at IS NOT NULL
             OR NEW.last_error IS NOT NULL
             OR NOT EXISTS (
                SELECT 1
                FROM model_monitoring_alerts a
                JOIN model_monitoring_runs r ON r.id = NEW.run_id
                WHERE a.id = NEW.alert_id
                  AND a.tenant_id = NEW.tenant_id
                  AND a.latest_run_id = NEW.run_id
                  AND r.tenant_id = NEW.tenant_id
                  AND r.environment = a.environment
                  AND r.champion_model_version_id IS a.champion_model_version_id
             )
            BEGIN SELECT RAISE(ABORT, 'monitoring notification must reference a same-tenant current alert and run and start pending'); END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_notifications_identity_guard
            BEFORE UPDATE ON model_monitoring_notifications
            WHEN NEW.id IS NOT OLD.id
             OR NEW.tenant_id IS NOT OLD.tenant_id
             OR NEW.alert_id IS NOT OLD.alert_id
             OR NEW.run_id IS NOT OLD.run_id
             OR NEW.payload IS NOT OLD.payload
             OR NEW.created_at IS NOT OLD.created_at
             OR NEW.attempts < OLD.attempts
             OR NEW.status NOT IN ('PENDING', 'PROCESSING', 'SENT', 'DEAD')
             OR (OLD.status = 'PENDING' AND NEW.status NOT IN ('PENDING', 'PROCESSING'))
             OR (OLD.status = 'PROCESSING' AND NEW.status NOT IN ('PROCESSING', 'PENDING', 'SENT', 'DEAD'))
             OR (OLD.status IN ('SENT', 'DEAD') AND NEW.status IS NOT OLD.status)
            BEGIN SELECT RAISE(ABORT, 'monitoring notification identity or delivery state is invalid'); END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_notifications_no_delete
            BEFORE DELETE ON model_monitoring_notifications
            BEGIN SELECT RAISE(ABORT, 'monitoring notification delivery history cannot be deleted'); END
            """,
        ])
        with engine.begin() as connection:
            for statement in statements:
                connection.execute(text(statement))
    elif engine.dialect.name == "postgresql":
        raise RuntimeError(
            "PostgreSQL audit triggers and RLS policies are managed by Alembic, not application startup."
        )


def _install_financial_investigation_guards(engine) -> None:
    """Protect immutable evidence and append-only activity in local SQLite deployments."""
    if engine.dialect.name != "sqlite":
        return
    statements = [
        """
        CREATE TRIGGER IF NOT EXISTS financial_investigations_identity_guard
        BEFORE UPDATE ON financial_investigations
        WHEN NEW.id IS NOT OLD.id
          OR NEW.tenant_id IS NOT OLD.tenant_id
          OR NEW.created_by_user_id IS NOT OLD.created_by_user_id
          OR NEW.source_filename IS NOT OLD.source_filename
          OR NEW.report_version IS NOT OLD.report_version
          OR NEW.dataset_fingerprint_sha256 IS NOT OLD.dataset_fingerprint_sha256
          OR NEW.transaction_count IS NOT OLD.transaction_count
          OR NEW.finding_count IS NOT OLD.finding_count
          OR NEW.report IS NOT OLD.report
          OR NEW.created_at IS NOT OLD.created_at
          OR NEW.status NOT IN ('OPEN', 'IN_REVIEW', 'ESCALATED', 'CLOSED')
        BEGIN SELECT RAISE(ABORT, 'financial investigation evidence is immutable'); END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS financial_investigations_chain_head_guard
        BEFORE UPDATE OF last_event_hash ON financial_investigations
        WHEN NEW.last_event_hash IS NOT OLD.last_event_hash
         AND NOT EXISTS (
            SELECT 1 FROM financial_investigation_events e
            WHERE e.investigation_id = OLD.id
              AND e.tenant_id = OLD.tenant_id
              AND e.previous_hash = OLD.last_event_hash
              AND e.event_hash = NEW.last_event_hash
         )
        BEGIN SELECT RAISE(ABORT, 'financial investigation chain head requires a matching appended event'); END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS financial_investigations_no_delete
        BEFORE DELETE ON financial_investigations
        BEGIN SELECT RAISE(ABORT, 'financial investigation records are retained'); END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS financial_investigation_findings_parent_guard
        BEFORE INSERT ON financial_investigation_findings
        WHEN NOT EXISTS (
            SELECT 1 FROM financial_investigations i
            WHERE i.id = NEW.investigation_id AND i.tenant_id = NEW.tenant_id
        )
         OR NEW.status <> 'UNREVIEWED'
         OR NEW.reviewed_by_user_id IS NOT NULL
         OR NEW.reviewed_at IS NOT NULL
         OR NEW.review_rationale IS NOT NULL
        BEGIN SELECT RAISE(ABORT, 'finding must belong to the same tenant and start unreviewed'); END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS financial_investigation_findings_identity_guard
        BEFORE UPDATE ON financial_investigation_findings
        WHEN NEW.id IS NOT OLD.id
          OR NEW.investigation_id IS NOT OLD.investigation_id
          OR NEW.tenant_id IS NOT OLD.tenant_id
          OR NEW.finding_key IS NOT OLD.finding_key
          OR NEW.code IS NOT OLD.code
          OR NEW.category IS NOT OLD.category
          OR NEW.severity IS NOT OLD.severity
          OR NEW.subject_type IS NOT OLD.subject_type
          OR NEW.subject_ref IS NOT OLD.subject_ref
          OR NEW.description IS NOT OLD.description
          OR NEW.transaction_refs IS NOT OLD.transaction_refs
          OR NEW.evidence IS NOT OLD.evidence
          OR NEW.priority_score IS NOT OLD.priority_score
          OR NEW.priority_band IS NOT OLD.priority_band
          OR NEW.created_at IS NOT OLD.created_at
          OR NEW.status NOT IN ('UNREVIEWED', 'IN_REVIEW', 'NEEDS_MORE_INFO', 'ESCALATED', 'SUPPORTED_PATTERN', 'NOT_SUPPORTED')
          OR (OLD.status IN ('SUPPORTED_PATTERN', 'NOT_SUPPORTED') AND (
              NEW.status IS NOT OLD.status
              OR NEW.review_rationale IS NOT OLD.review_rationale
              OR NEW.reviewed_by_user_id IS NOT OLD.reviewed_by_user_id
              OR NEW.reviewed_at IS NOT OLD.reviewed_at
          ))
          OR (NEW.reviewed_by_user_id IS NULL OR NEW.reviewed_at IS NULL
              OR length(trim(coalesce(NEW.review_rationale, ''))) < 10)
          OR (NEW.reviewed_by_user_id IS NOT NULL AND NOT EXISTS (
              SELECT 1 FROM users u
              WHERE u.id = NEW.reviewed_by_user_id AND u.tenant_id = NEW.tenant_id
          ))
          OR NOT EXISTS (
              SELECT 1 FROM financial_investigation_events e
              WHERE e.investigation_id = OLD.investigation_id
                AND e.tenant_id = OLD.tenant_id
                AND e.action = 'FINDING_DISPOSITION_CHANGED'
                AND e.actor_user_id = NEW.reviewed_by_user_id
                AND json_extract(e.details, '$.finding_key') = NEW.finding_key
                AND json_extract(e.details, '$.status') = NEW.status
                AND json_extract(e.details, '$.rationale') = NEW.review_rationale
          )
          OR (NEW.status IN ('SUPPORTED_PATTERN', 'NOT_SUPPORTED') AND (
              length(trim(coalesce(NEW.review_rationale, ''))) < 20
              OR NOT EXISTS (
                  SELECT 1 FROM users u
                  WHERE u.id = NEW.reviewed_by_user_id
                    AND u.tenant_id = NEW.tenant_id
                    AND u.role IN ('senior_investigator', 'security_admin')
              )
          ))
        BEGIN SELECT RAISE(ABORT, 'finding evidence is immutable and review transitions require rationale'); END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS financial_investigation_findings_no_delete
        BEFORE DELETE ON financial_investigation_findings
        BEGIN SELECT RAISE(ABORT, 'financial investigation findings are retained'); END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS financial_investigation_events_insert_guard
        BEFORE INSERT ON financial_investigation_events
        WHEN NOT EXISTS (
            SELECT 1 FROM financial_investigations i
            WHERE i.id = NEW.investigation_id
              AND i.tenant_id = NEW.tenant_id
              AND i.last_event_hash = NEW.previous_hash
        )
         OR (NEW.actor_user_id IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM users u
            WHERE u.id = NEW.actor_user_id AND u.tenant_id = NEW.tenant_id
        ))
         OR NEW.sequence <> (
            SELECT coalesce(max(e.sequence), 0) + 1
            FROM financial_investigation_events e
            WHERE e.investigation_id = NEW.investigation_id
        )
         OR (NEW.sequence = 1 AND (
            NEW.action <> 'INVESTIGATION_CREATED'
            OR NOT EXISTS (
                SELECT 1 FROM financial_investigations i
                WHERE i.id = NEW.investigation_id
                  AND i.tenant_id = NEW.tenant_id
                  AND i.created_by_user_id = NEW.actor_user_id
            )
        ))
         OR (NEW.sequence > 1 AND NEW.action <> 'FINDING_DISPOSITION_CHANGED')
        BEGIN SELECT RAISE(ABORT, 'investigation activity must append to the same-tenant hash chain'); END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS financial_investigation_events_no_update
        BEFORE UPDATE ON financial_investigation_events
        BEGIN SELECT RAISE(ABORT, 'financial investigation activity is append-only'); END
        """,
        """
        CREATE TRIGGER IF NOT EXISTS financial_investigation_events_no_delete
        BEFORE DELETE ON financial_investigation_events
        BEGIN SELECT RAISE(ABORT, 'financial investigation activity is append-only'); END
        """,
    ]
    with engine.begin() as connection:
        for statement in statements:
            connection.execute(text(statement))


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


def _upgrade_tenant_columns(engine) -> None:
    """Additive migration for installations created before tenant columns existed."""
    additions = {
        "users": {
            "tenant_id": "INTEGER REFERENCES tenants(id)",
            "oidc_issuer": "VARCHAR(255)",
            "oidc_subject": "VARCHAR(255)",
        },
        "cases": {"tenant_id": "INTEGER REFERENCES tenants(id)"},
        "transaction_events": {
            "tenant_id": "INTEGER REFERENCES tenants(id)",
            "producer_id": "VARCHAR(24)",
            "event_time": "DATETIME" if engine.dialect.name == "sqlite" else "TIMESTAMP WITH TIME ZONE",
            "schema_version": "VARCHAR(32)",
            "source_system": "VARCHAR(80)",
            "source_record_id": "VARCHAR(255)",
            "source_version": "VARCHAR(80)",
            "source_key_id": "VARCHAR(80)",
            "provenance_verified": "BOOLEAN DEFAULT FALSE",
            "provenance": "JSON",
            "model_version_id": "VARCHAR(64) REFERENCES model_versions(model_version)",
            "score_kind": "VARCHAR(40) DEFAULT 'uncalibrated_model_score'",
            "decision_threshold": "FLOAT",
        },
    }
    with engine.begin() as connection:
        inspector = __import__("sqlalchemy").inspect(connection)
        for table, columns in additions.items():
            existing = {item["name"] for item in inspector.get_columns(table)}
            for name, ddl in columns.items():
                if name not in existing:
                    connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_users_tenant_id ON users (tenant_id)"))
        connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_users_oidc_identity ON users (oidc_issuer, oidc_subject)"))
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_cases_tenant_id ON cases (tenant_id)"))
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_transaction_events_tenant_id ON transaction_events (tenant_id)"))
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_transaction_events_producer_id ON transaction_events (producer_id)"))
        connection.execute(text(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_transaction_source_record "
            "ON transaction_events (tenant_id, producer_id, source_system, source_record_id)"
        ))
        connection.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_outbox_tenant_status "
            "ON outbox_events (tenant_id, status, available_at)"
        ))
        connection.execute(text(
            "UPDATE transaction_events SET event_time = created_at WHERE event_time IS NULL"
        ))
        connection.execute(text(
            "UPDATE transaction_events SET schema_version = 'legacy-pca-v1' WHERE schema_version IS NULL"
        ))


def create_tenant(session_factory, *, slug: str, name: str) -> int:
    import re

    normalized = slug.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,46}[a-z0-9]", normalized):
        raise ValueError("Tenant slug must be 3-48 lowercase letters, digits or hyphens.")
    clean_name = name.strip()[:120]
    if not clean_name:
        raise ValueError("Tenant name is required.")
    with session_factory() as session:
        tenant = session.scalar(select(Tenant).where(Tenant.slug == normalized))
        if tenant:
            return tenant.id
        tenant = Tenant(slug=normalized, name=clean_name, active=True)
        session.add(tenant)
        session.commit()
        return tenant.id


def get_tenant_id(session, slug: str) -> int:
    tenant = session.scalar(select(Tenant).where(Tenant.slug == slug, Tenant.active.is_(True)))
    if tenant is None:
        raise ValueError(f"Active tenant {slug!r} was not found.")
    return tenant.id


def create_producer_credential(session_factory, *, tenant_slug: str, name: str) -> tuple[str, str]:
    """Create a producer token; only its SHA-256 digest is persisted and raw token shown once."""
    clean_name = name.strip()[:120]
    if not clean_name:
        raise ValueError("Producer name is required.")
    public_id = uuid.uuid4().hex[:16]
    token = f"flp_{public_id}_{secrets.token_urlsafe(32)}"
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with session_factory() as session:
        tenant_id = get_tenant_id(session, tenant_slug)
        session.add(ProducerCredential(
            public_id=public_id, tenant_id=tenant_id, name=clean_name, token_hash=digest, active=True
        ))
        session.commit()
    return public_id, token


def authenticate_producer(session_factory, token: str) -> dict | None:
    """Resolve a producer token without storing or logging its cleartext secret."""
    import hmac

    parts = token.split("_", 2)
    if len(parts) != 3 or parts[0] != "flp" or len(parts[1]) != 16:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with session_factory() as session:
        producer = session.scalar(
            select(ProducerCredential).where(ProducerCredential.public_id == parts[1])
        )
        if (
            producer is None
            or not producer.active
            or producer.revoked_at is not None
            or (producer.expires_at is not None and producer.expires_at <= datetime.now(UTC))
            or not hmac.compare_digest(producer.token_hash, digest)
        ):
            return None
        producer.last_used_at = datetime.now(UTC)
        identity = {
            "id": producer.id,
            "public_id": producer.public_id,
            "name": producer.name,
            "tenant_id": producer.tenant_id,
        }
        session.commit()
        return identity



def authenticate_producer_client(session_factory, client_id: str, client_secret: str) -> dict | None:
    """Authenticate an OAuth2 client_credentials request using the one-time producer secret."""
    import hmac

    if not re.fullmatch(r"[a-f0-9]{16}", str(client_id or "")):
        return None
    parts = str(client_secret or "").split("_", 2)
    if (
        len(parts) != 3
        or parts[0] != "flp"
        or parts[1] != client_id
    ):
        return None
    digest = hashlib.sha256(client_secret.encode("utf-8")).hexdigest()
    now = datetime.now(UTC)
    with session_factory() as session:
        producer = session.scalar(
            select(ProducerCredential).where(ProducerCredential.public_id == client_id)
        )
        producer_expiry = producer.expires_at if producer is not None else None
        if producer_expiry is not None and producer_expiry.tzinfo is None:
            producer_expiry = producer_expiry.replace(tzinfo=UTC)
        if (
            producer is None
            or not producer.active
            or producer.revoked_at is not None
            or (producer_expiry is not None and producer_expiry <= now)
            or not hmac.compare_digest(producer.token_hash, digest)
        ):
            return None
        tenant = session.get(Tenant, producer.tenant_id)
        if tenant is None or not tenant.active:
            return None
        return {
            "id": producer.id,
            "public_id": producer.public_id,
            "name": producer.name,
            "tenant_id": producer.tenant_id,
        }


def issue_producer_access_token(
    session_factory,
    *,
    client_id: str,
    client_secret: str,
    requested_scopes: list[str],
    lifetime_seconds: int = 900,
) -> dict | None:
    """Issue an opaque OAuth2 bearer token; only the SHA-256 digest is persisted."""
    allowed_scopes = {"transactions:write"}
    scopes = sorted(set(requested_scopes))
    if not scopes or not set(scopes).issubset(allowed_scopes):
        raise ValueError("One or more requested OAuth scopes are not supported.")
    if not isinstance(lifetime_seconds, int) or not 60 <= lifetime_seconds <= 3600:
        raise ValueError("Producer access-token lifetime must be between 60 and 3600 seconds.")
    identity = authenticate_producer_client(session_factory, client_id, client_secret)
    if identity is None:
        return None
    access_token = f"flx_at_{secrets.token_urlsafe(48)}"
    digest = hashlib.sha256(access_token.encode("utf-8")).hexdigest()
    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=lifetime_seconds)
    with session_factory() as session:
        session.add(
            ProducerAccessToken(
                token_hash=digest,
                producer_id=identity["id"],
                tenant_id=identity["tenant_id"],
                scopes=scopes,
                created_at=now,
                expires_at=expires_at,
            )
        )
        session.commit()
    return {
        "access_token": access_token,
        "token_type": "Bearer",  # nosec B105 - OAuth2 response metadata, not a secret; access_token is random and stored only as a hash
        "expires_in": lifetime_seconds,
        "scope": " ".join(scopes),
    }


def authenticate_producer_access_token(
    session_factory,
    token: str,
    *,
    required_scope: str = "transactions:write",
) -> dict | None:
    """Validate a short-lived access token and its parent client/revocation state."""
    import hmac

    if not isinstance(token, str) or not token.startswith("flx_at_") or len(token) > 256:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = datetime.now(UTC)
    with session_factory() as session:
        row = session.execute(
            select(ProducerAccessToken, ProducerCredential)
            .join(ProducerCredential, ProducerCredential.id == ProducerAccessToken.producer_id)
            .where(ProducerAccessToken.token_hash == digest)
        ).first()
        if row is None:
            return None
        access, producer = row
        tenant = session.get(Tenant, access.tenant_id)
        access_expiry = access.expires_at
        if access_expiry.tzinfo is None:
            access_expiry = access_expiry.replace(tzinfo=UTC)
        producer_expiry = producer.expires_at
        if producer_expiry is not None and producer_expiry.tzinfo is None:
            producer_expiry = producer_expiry.replace(tzinfo=UTC)
        if (
            not hmac.compare_digest(access.token_hash, digest)
            or access.revoked_at is not None
            or access_expiry <= now
            or not producer.active
            or producer.revoked_at is not None
            or (producer_expiry is not None and producer_expiry <= now)
            or producer.tenant_id != access.tenant_id
            or tenant is None
            or not tenant.active
            or required_scope not in (access.scopes or [])
        ):
            return None
        access.last_used_at = now
        identity = {
            "id": producer.id,
            "public_id": producer.public_id,
            "name": producer.name,
            "tenant_id": producer.tenant_id,
            "scopes": list(access.scopes or []),
            "access_token_id": access.id,
        }
        session.commit()
        return identity



def revoke_producer_access_token(
    session_factory,
    *,
    client_id: str,
    client_secret: str,
    access_token: str,
) -> bool:
    """Revoke an access token only when it belongs to the authenticated producer client."""
    identity = authenticate_producer_client(session_factory, client_id, client_secret)
    if identity is None or not isinstance(access_token, str) or not access_token.startswith("flx_at_"):
        return False
    digest = hashlib.sha256(access_token.encode("utf-8")).hexdigest()
    now = datetime.now(UTC)
    with session_factory() as session:
        row = session.scalar(
            select(ProducerAccessToken).where(
                ProducerAccessToken.token_hash == digest,
                ProducerAccessToken.producer_id == identity["id"],
            )
        )
        if row is None:
            return False
        if row.revoked_at is None:
            row.revoked_at = now
            session.commit()
        return True


def revoke_producer_credential(session_factory, public_id: str) -> None:
    with session_factory() as session:
        producer = session.scalar(
            select(ProducerCredential).where(ProducerCredential.public_id == public_id)
        )
        if producer is None:
            raise ValueError("Producer credential was not found.")
        producer.active = False
        producer.revoked_at = datetime.now(UTC)
        session.commit()


def init_database(database_url: str):
    """Create local SQLite schemas or validate an externally migrated PostgreSQL schema.

    PostgreSQL production deployments must run `fraudlens db-upgrade` with the
    migration credential before starting the application with its restricted runtime role.
    """
    engine = make_engine(database_url)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)

    if engine.dialect.name == "sqlite":
        # Local development and unit tests retain a convenient disposable DB workflow.
        Base.metadata.create_all(engine)
        _upgrade_tenant_columns(engine)
        with sessions() as session:
            tenant = session.scalar(select(Tenant).where(Tenant.slug == "default"))
            if tenant is None:
                tenant = Tenant(slug="default", name="Default workspace", active=True)
                session.add(tenant)
                session.flush()
            tenant_id = tenant.id
            session.execute(
                text("UPDATE users SET tenant_id = :tenant_id WHERE tenant_id IS NULL"),
                {"tenant_id": tenant_id},
            )
            session.execute(
                text("UPDATE cases SET tenant_id = :tenant_id WHERE tenant_id IS NULL"),
                {"tenant_id": tenant_id},
            )
            session.execute(
                text("UPDATE transaction_events SET tenant_id = :tenant_id WHERE tenant_id IS NULL"),
                {"tenant_id": tenant_id},
            )
            session.execute(
                text("UPDATE transaction_events SET producer_id = 'legacy' WHERE producer_id IS NULL")
            )
            session.commit()
            _seal_legacy_audit_events(session)
        _install_audit_guards(engine)
        _install_financial_investigation_guards(engine)
        return sessions

    if engine.dialect.name != "postgresql":
        engine.dispose()
        raise RuntimeError("FraudLens supports SQLite for local use and PostgreSQL for production.")

    with engine.connect() as connection:
        table_names = set(__import__("sqlalchemy").inspect(connection).get_table_names())
        if "alembic_version" not in table_names:
            engine.dispose()
            raise RuntimeError(
                "PostgreSQL schema is not migrated. Run 'fraudlens db-upgrade' with "
                "FRAUDLENS_MIGRATION_DATABASE_URL before starting the application."
            )
        revision = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
    if revision != CURRENT_SCHEMA_REVISION:
        engine.dispose()
        raise RuntimeError(
            f"PostgreSQL schema revision {revision!r} is not supported; expected "
            f"{CURRENT_SCHEMA_REVISION!r}. Run 'fraudlens db-upgrade' before deployment."
        )
    return sessions


def create_cases(
    session,
    scored_frame,
    *,
    actor: str = "system:batch-score",
    feature_columns: list[str] | None = None,
    tenant_id: int = 1,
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
        client_ref = str(row.get("transaction_id", row.get("TransactionID", f"batch-{row_index}")))
        ref_digest = hashlib.sha256(client_ref.encode("utf-8")).hexdigest()[:32]
        ref = f"t{tenant_id}:batch:{ref_digest}"
        exists = session.scalar(
            select(Case.id).where(Case.tenant_id == tenant_id, Case.transaction_ref == ref)
        )
        if exists:
            continue
        payload = _json_safe({
            column: row[column]
            for column in retained_features
            if column in row.index
        })
        case = Case(
            transaction_ref=ref,
            tenant_id=tenant_id,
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


def _validate_source_provenance(
    provenance: dict | None,
    *,
    event_time: datetime,
    schema_version: str,
) -> dict | None:
    """Re-check the narrow provenance contract at the persistence boundary."""
    if provenance is None:
        return None
    required = {
        "source_system": 80,
        "source_record_id": 255,
        "source_version": 80,
        "signing_key_id": 80,
        "source_event_time": 64,
        "source_schema_version": 32,
        "source_signed_at": 64,
        "fetched_at": 64,
    }
    if not isinstance(provenance, dict) or provenance.get("signature_verified") is not True:
        raise ValueError("Verified source provenance is required.")
    normalized: dict[str, Any] = {}
    for field, max_length in required.items():
        value = provenance.get(field)
        if not isinstance(value, str) or not value or len(value) > max_length:
            raise ValueError(f"Source provenance field {field} is invalid.")
        normalized[field] = value

    def parse_time(field: str) -> datetime:
        try:
            value = datetime.fromisoformat(normalized[field].replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"Source provenance timestamp {field} is invalid.") from None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(f"Source provenance timestamp {field} must include a timezone.")
        return value.astimezone(UTC)

    source_event_time = parse_time("source_event_time")
    signed_at = parse_time("source_signed_at")
    fetched_at = parse_time("fetched_at")
    event_time_utc = (
        event_time.replace(tzinfo=UTC)
        if event_time.tzinfo is None
        else event_time.astimezone(UTC)
    )
    if source_event_time != event_time_utc:
        raise ValueError("Verified source event time does not match the scored event.")
    if normalized["source_schema_version"] != schema_version:
        raise ValueError("Verified source schema version does not match the scored event.")
    now = datetime.now(UTC)
    signed_age = (now - signed_at).total_seconds()
    fetched_age = (now - fetched_at).total_seconds()
    if signed_age > 300 or signed_age < -60 or fetched_age < -60 or fetched_age > 300:
        raise ValueError("Source provenance timestamps are outside the permitted freshness window.")
    if signed_at > fetched_at + timedelta(seconds=60):
        raise ValueError("Source signature time is later than the fetch time.")
    return {
        **normalized,
        "signature_verified": True,
    }


def record_realtime_transaction(
    session,
    *,
    transaction_ref: str,
    scored_row: dict,
    source: str = "api",
    scenario: str | None = None,
    tenant_id: int = 1,
    producer_id: str = "legacy",
    event_time: str | None = None,
    schema_version: str = "legacy-pca-v1",
    provenance: dict | None = None,
    model_version_id: str | None = None,
    shadow_predictions: list[dict] | None = None,
) -> tuple[TransactionEvent, Case | None]:
    """Persist a score and its case atomically; database uniqueness is the idempotency gate."""
    payload = _json_safe(scored_row.get("payload", {}))
    reject_prohibited_sensitive_columns(payload.keys())
    parsed_event_time = datetime.fromisoformat(
        (event_time or datetime.now(UTC).isoformat()).replace("Z", "+00:00")
    )
    if parsed_event_time.tzinfo is None or parsed_event_time.utcoffset() is None:
        raise ValueError("Transaction event_time must include a timezone.")
    if not isinstance(schema_version, str) or not schema_version or len(schema_version) > 32:
        raise ValueError("Transaction schema_version must be a non-empty short identifier.")
    safe_provenance = _validate_source_provenance(
        provenance,
        event_time=parsed_event_time,
        schema_version=schema_version,
    )
    risk_tier = str(scored_row["risk_tier"])
    event_record = TransactionEvent(
        transaction_ref=transaction_ref,
        tenant_id=tenant_id,
        producer_id=producer_id,
        event_time=parsed_event_time,
        schema_version=schema_version,
        source_system=safe_provenance["source_system"] if safe_provenance else None,
        source_record_id=safe_provenance["source_record_id"] if safe_provenance else None,
        source_version=safe_provenance["source_version"] if safe_provenance else None,
        source_key_id=safe_provenance["signing_key_id"] if safe_provenance else None,
        provenance_verified=safe_provenance is not None,
        provenance=_json_safe(safe_provenance or {}),
        model_name=str(scored_row["model_name"]),
        model_score=float(scored_row["model_score"]),
        score_kind=str(scored_row.get("score_kind", "uncalibrated_model_score"))[:40],
        decision_threshold=(
            float(scored_row["decision_threshold"])
            if scored_row.get("decision_threshold") is not None else None
        ),
        model_version_id=model_version_id,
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
                tenant_id=tenant_id,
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
        session.flush()
        for shadow in shadow_predictions or []:
            model_version = str(shadow.get("model_version_id", ""))[:64]
            try:
                with session.begin_nested():
                    prediction_status = str(shadow.get("prediction_status", "ERROR"))
                    model_score = shadow.get("model_score")
                    if not model_version:
                        raise ValueError("Shadow prediction is missing a model version.")
                    session.add(
                        ModelShadowPrediction(
                            transaction_event_id=event_record.id,
                            tenant_id=tenant_id,
                            model_version_id=model_version,
                            prediction_status=prediction_status,
                            model_score=float(model_score) if model_score is not None else None,
                            score_kind=str(shadow.get("score_kind", "uncalibrated_model_score"))[:40],
                            decision_threshold=(
                                float(shadow["decision_threshold"])
                                if shadow.get("decision_threshold") is not None else None
                            ),
                            risk_tier=str(shadow["risk_tier"]) if shadow.get("risk_tier") else None,
                            error_code=str(shadow["error_code"])[:80] if shadow.get("error_code") else None,
                            created_at=datetime.now(UTC),
                        )
                    )
                    session.flush()
            except (SQLAlchemyError, ValueError, TypeError, KeyError, OverflowError) as exc:
                logger.warning(
                    "Skipping invalid shadow prediction for model %s (%s)",
                    model_version[:12] or "unknown",
                    type(exc).__name__,
                )
        outbox_payload = {
            "event_id": event_record.id,
            "transaction_ref": event_record.transaction_ref,
            "risk_tier": event_record.risk_tier,
            "case_id": case.id if case is not None else None,
            "event_time": event_record.event_time.isoformat(),
            "schema_version": event_record.schema_version,
            "source_system": event_record.source_system,
            "source_record_id": event_record.source_record_id,
            "source_version": event_record.source_version,
            "source_key_id": event_record.source_key_id,
            "provenance_verified": event_record.provenance_verified,
        }
        session.add(
            OutboxEvent(
                tenant_id=tenant_id,
                event_type="transaction.scored",
                payload=outbox_payload,
                status="pending",
                attempts=0,
                available_at=datetime.now(UTC),
            )
        )
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise DuplicateTransactionError("Transaction reference already exists or issuer source record was already processed.") from exc
    return event_record, case



@contextmanager
def tenant_session(session_factory, tenant_id: int):
    """Open a tenant-scoped session; PostgreSQL RLS reads this transaction-local setting."""
    if not isinstance(tenant_id, int) or tenant_id < 1:
        raise ValueError("A valid tenant ID is required for tenant-scoped database access.")
    with session_factory() as session:
        if session.bind is not None and session.bind.dialect.name == "postgresql":
            session.execute(
                text("SELECT set_config('fraudlens.tenant_id', :tenant_id, true)"),
                {"tenant_id": str(tenant_id)},
            )
        yield session
