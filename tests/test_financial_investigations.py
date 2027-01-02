from __future__ import annotations

from datetime import UTC, datetime

import pytest
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from fraudlens.security import create_local_user
from fraudlens.storage import (
    FinancialInvestigation,
    FinancialInvestigationEvent,
    FinancialInvestigationFinding,
    append_financial_investigation_event,
    create_financial_investigation,
    create_tenant,
    init_database,
    tenant_session,
    verify_financial_investigation_chain,
)


def sample_report() -> dict:
    return {
        "report_version": "1.0",
        "dataset_fingerprint_sha256": "a" * 64,
        "overview": {"transaction_count": 3, "finding_count": 1},
        "model_evidence": {"status": "insufficient_sample", "calibrated_probability": False},
        "network": {"short_cycles_detected": 1},
        "findings": [
            {
                "finding_id": "F-0123456789AB",
                "code": "SHORT_CIRCULAR_FUND_FLOW",
                "category": "BEHAVIOURAL",
                "severity": "high",
                "subject_type": "ACCOUNT_NETWORK",
                "subject_ref": "A -> B -> C -> A",
                "description": "A short directed transfer cycle was observed.",
                "transaction_refs": ["T-1", "T-2", "T-3"],
                "evidence": {"accounts": ["A", "B", "C"]},
                "priority_score": 82.0,
                "priority_band": "HIGH",
            }
        ],
        "prioritized_transactions": [],
        "limitations": ["Exploratory analysis only."],
    }


def test_investigation_snapshot_finding_and_activity_chain_persist():
    sessions = init_database("sqlite:///:memory:")
    create_local_user(
        sessions,
        username="reviewer-one",
        password="test-passphrase-strong-123",
        role="fraud_analyst",
    )
    with tenant_session(sessions, 1) as session:
        investigation = create_financial_investigation(
            session,
            tenant_id=1,
            created_by_user_id=1,
            actor="reviewer-one",
            title="October network review",
            source_filename="october-ledger.csv",
            report=sample_report(),
        )
        investigation_id = investigation.id
        session.commit()

    with tenant_session(sessions, 1) as session:
        investigation = session.get(FinancialInvestigation, investigation_id)
        finding = session.scalar(
            select(FinancialInvestigationFinding).where(
                FinancialInvestigationFinding.investigation_id == investigation_id
            )
        )
        events = session.scalars(
            select(FinancialInvestigationEvent)
            .where(FinancialInvestigationEvent.investigation_id == investigation_id)
            .order_by(FinancialInvestigationEvent.sequence)
        ).all()
        assert investigation is not None
        assert investigation.report["dataset_fingerprint_sha256"] == "a" * 64
        assert investigation.transaction_count == 3
        assert finding is not None
        assert finding.status == "UNREVIEWED"
        assert finding.transaction_refs == ["T-1", "T-2", "T-3"]
        assert [event.sequence for event in events] == [1]
        assert events[0].action == "INVESTIGATION_CREATED"
        assert verify_financial_investigation_chain(session, investigation=investigation)


def test_activity_events_append_to_hash_chain_in_contiguous_sequence():
    sessions = init_database("sqlite:///:memory:")
    create_local_user(
        sessions,
        username="reviewer-two",
        password="test-passphrase-strong-123",
        role="fraud_analyst",
    )
    with tenant_session(sessions, 1) as session:
        investigation = create_financial_investigation(
            session,
            tenant_id=1,
            created_by_user_id=1,
            actor="reviewer-two",
            title="Review",
            source_filename="ledger.csv",
            report=sample_report(),
        )
        investigation_id = investigation.id
        finding = session.scalar(
            select(FinancialInvestigationFinding).where(
                FinancialInvestigationFinding.investigation_id == investigation_id
            )
        )
        append_financial_investigation_event(
            session,
            investigation_id=investigation_id,
            tenant_id=1,
            actor_user_id=1,
            actor="reviewer-two",
            action="FINDING_DISPOSITION_CHANGED",
            details={
                "finding_key": finding.finding_key,
                "finding_code": finding.code,
                "previous_status": finding.status,
                "status": "IN_REVIEW",
                "rationale": "A second event follows the creation event.",
            },
        )
        finding.status = "IN_REVIEW"
        finding.reviewed_by_user_id = 1
        finding.reviewed_at = datetime.now(UTC)
        finding.review_rationale = "A second event follows the creation event."
        session.commit()

    with tenant_session(sessions, 1) as session:
        investigation = session.get(FinancialInvestigation, investigation_id)
        events = session.scalars(
            select(FinancialInvestigationEvent)
            .where(FinancialInvestigationEvent.investigation_id == investigation_id)
            .order_by(FinancialInvestigationEvent.sequence)
        ).all()
        assert [event.sequence for event in events] == [1, 2]
        assert events[1].previous_hash == events[0].event_hash
        assert verify_financial_investigation_chain(session, investigation=investigation)


def test_investigation_event_history_cannot_be_updated_or_deleted():
    sessions = init_database("sqlite:///:memory:")
    create_local_user(
        sessions,
        username="reviewer-three",
        password="test-passphrase-strong-123",
        role="fraud_analyst",
    )
    with tenant_session(sessions, 1) as session:
        investigation = create_financial_investigation(
            session,
            tenant_id=1,
            created_by_user_id=1,
            actor="reviewer-three",
            title="Review",
            source_filename="ledger.csv",
            report=sample_report(),
        )
        investigation_id = investigation.id
        session.commit()

    with tenant_session(sessions, 1) as session:
        event = session.scalar(
            select(FinancialInvestigationEvent).where(
                FinancialInvestigationEvent.investigation_id == investigation_id
            )
        )
        with pytest.raises(IntegrityError):
            session.execute(
                update(FinancialInvestigationEvent)
                .where(FinancialInvestigationEvent.id == event.id)
                .values(action="FORGED")
            )
            session.commit()
        session.rollback()


def test_finding_evidence_cannot_be_mutated_after_report_creation():
    sessions = init_database("sqlite:///:memory:")
    create_local_user(
        sessions,
        username="reviewer-four",
        password="test-passphrase-strong-123",
        role="fraud_analyst",
    )
    with tenant_session(sessions, 1) as session:
        investigation = create_financial_investigation(
            session,
            tenant_id=1,
            created_by_user_id=1,
            actor="reviewer-four",
            title="Review",
            source_filename="ledger.csv",
            report=sample_report(),
        )
        finding = session.scalar(
            select(FinancialInvestigationFinding).where(
                FinancialInvestigationFinding.investigation_id == investigation.id
            )
        )
        finding.evidence = {"changed": True}
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()


def test_investigation_creator_must_belong_to_the_same_tenant():
    sessions = init_database("sqlite:///:memory:")
    create_local_user(
        sessions,
        username="tenant-one-user",
        password="test-passphrase-strong-123",
        role="fraud_analyst",
    )
    tenant_two = create_tenant(sessions, slug="tenant-two", name="Tenant Two")
    with pytest.raises(ValueError, match="same tenant"):
        with tenant_session(sessions, tenant_two) as session:
            create_financial_investigation(
                session,
                tenant_id=tenant_two,
                created_by_user_id=1,
                actor="tenant-one-user",
                title="Cross tenant test",
                source_filename="ledger.csv",
                report=sample_report(),
            )
