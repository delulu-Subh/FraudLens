"""Append-only and tamper-evidence tests for the investigation audit trail."""

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from fraudlens.storage import (
    AuditEvent,
    Case,
    append_audit_event,
    init_database,
    record_realtime_transaction,
    verify_audit_chain,
)


def create_case_with_audit(session):
    case = Case(
        transaction_ref="audit-case-001",
        model_name="baseline",
        model_score=0.9,
        risk_percentile=99.0,
        risk_tier="HIGH",
        payload={"Amount": 50.0},
    )
    session.add(case)
    session.flush()
    append_audit_event(
        session,
        case_id=case.id,
        actor="unit-test",
        action="CASE_CREATED",
        details="Created for audit-chain test.",
    )
    session.commit()
    return case.id


def test_audit_chain_verifies_and_database_rejects_mutation(tmp_path):
    sessions = init_database(f"sqlite:///{tmp_path / 'audit.sqlite'}")
    with sessions() as session:
        case_id = create_case_with_audit(session)
        assert verify_audit_chain(session) is True
        audit = session.scalar(select(AuditEvent).where(AuditEvent.case_id == case_id))
        with pytest.raises(DBAPIError):
            session.execute(
                text("UPDATE audit_events SET details = 'tampered' WHERE id = :id"),
                {"id": audit.id},
            )
        session.rollback()
    with sessions() as session:
        assert verify_audit_chain(session) is True


def test_hash_chain_detects_out_of_band_audit_tampering(tmp_path):
    sessions = init_database(f"sqlite:///{tmp_path / 'audit.sqlite'}")
    with sessions() as session:
        create_case_with_audit(session)
        session.execute(text("DROP TRIGGER fraudlens_audit_no_update"))
        session.execute(text("UPDATE audit_events SET details = 'tampered' WHERE id = 1"))
        session.commit()
    with sessions() as session:
        assert verify_audit_chain(session) is False


def test_repeated_batch_transaction_reference_is_not_rewritten_with_timestamp(tmp_path):
    import pandas as pd

    sessions = init_database(f"sqlite:///{tmp_path / 'audit.sqlite'}")
    frame = pd.DataFrame({
        "transaction_id": ["same-txn", "same-txn"],
        "model_name": ["baseline", "baseline"],
        "model_score": [0.9, 0.8],
        "risk_percentile": [99.0, 98.0],
        "risk_tier": ["HIGH", "HIGH"],
        "Amount": [50.0, 55.0],
    })
    from fraudlens.storage import create_cases

    with sessions() as session:
        assert create_cases(session, frame) == 1
    with sessions() as session:
        case = session.scalar(select(Case).where(Case.tenant_id == 1))
        assert case is not None
        assert case.transaction_ref.startswith("t1:batch:")
        assert session.scalar(select(Case.id).where(Case.tenant_id == 1)) == case.id
        assert verify_audit_chain(session) is True


def test_transaction_event_rows_are_append_only_at_database_level(tmp_path):
    sessions = init_database(f"sqlite:///{tmp_path / 'events.sqlite'}")
    with sessions() as session:
        record_realtime_transaction(
            session,
            transaction_ref="immutable-event",
            scored_row={
                "model_name": "baseline",
                "model_score": 0.1,
                "risk_percentile": 20.0,
                "risk_tier": "LOW",
                "payload": {"Amount": 10.0},
            },
        )
        with pytest.raises(DBAPIError):
            session.execute(
                text("UPDATE transaction_events SET model_score = 0.99 WHERE transaction_ref = 'immutable-event'")
            )
        session.rollback()
        with pytest.raises(DBAPIError):
            session.execute(
                text("DELETE FROM transaction_events WHERE transaction_ref = 'immutable-event'")
            )
        session.rollback()
