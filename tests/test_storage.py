from datetime import UTC, datetime

import pandas as pd
import pytest
from sqlalchemy import select

from fraudlens.storage import (
    Case,
    DuplicateTransactionError,
    TransactionEvent,
    create_cases,
    init_database,
    record_realtime_transaction,
)


def test_create_cases_persists_case_and_audit_event():
    sessions = init_database("sqlite:///:memory:")
    scored = pd.DataFrame(
        {
            "transaction_id": ["txn-001"],
            "Amount": [42.5],
            "V1": [0.4],
            "model_name": ["logistic_regression"],
            "model_score": [0.91],
            "risk_percentile": [99.0],
            "risk_tier": ["HIGH"],
            "decision_threshold": [0.5],
            "rank": [1],
        }
    )
    with sessions() as session:
        assert create_cases(session, scored) == 1
        case = session.scalar(select(Case).where(Case.tenant_id == 1))
        assert case is not None
        assert case.status == "NEW"
        assert case.amount == 42.5
        assert len(case.audit_events) == 1
        assert case.audit_events[0].action == "CASE_CREATED"


def test_realtime_event_is_persisted_and_flagged_event_opens_case():
    sessions = init_database("sqlite:///:memory:")
    scored_row = {
        "model_name": "logistic_regression",
        "model_score": 0.97,
        "risk_percentile": 99.0,
        "risk_tier": "HIGH",
        "decision_threshold": 0.8,
        "payload": {"Amount": 125.0, "V1": 0.4},
    }
    with sessions() as session:
        event, case = record_realtime_transaction(
            session,
            transaction_ref="stream-001",
            scored_row=scored_row,
            source="test",
            scenario="synthetic_anomaly_injected",
        )
        assert event.id is not None
        assert event.case_id == case.id
        assert case is not None
        assert case.status == "NEW"
        saved = session.get(TransactionEvent, event.id)
        assert saved.transaction_ref == "stream-001"
        assert saved.payload["Amount"] == 125.0
        assert saved.event_time is not None
        assert saved.schema_version == "legacy-pca-v1"


def test_low_risk_realtime_event_does_not_open_case():
    sessions = init_database("sqlite:///:memory:")
    with sessions() as session:
        event, case = record_realtime_transaction(
            session,
            transaction_ref="stream-low",
            scored_row={
                "model_name": "logistic_regression", "model_score": 0.02,
                "risk_percentile": 20.0, "risk_tier": "LOW",
                "payload": {"Amount": 12.0},
            },
        )
        assert event.id is not None
        assert case is None
        assert event.case_id is None


def test_realtime_event_rejects_duplicate_reference():
    sessions = init_database("sqlite:///:memory:")
    scored = {
        "model_name": "baseline", "model_score": 0.2,
        "risk_percentile": 10.0, "risk_tier": "LOW", "payload": {"Amount": 1.0},
    }
    with sessions() as session:
        record_realtime_transaction(session, transaction_ref="same-ref", scored_row=scored)
        with pytest.raises(DuplicateTransactionError, match="already exists"):
            record_realtime_transaction(session, transaction_ref="same-ref", scored_row=scored)


def test_duplicate_flagged_transaction_is_converted_to_idempotency_conflict():
    import pytest

    from fraudlens.storage import DuplicateTransactionError, record_realtime_transaction

    sessions = init_database("sqlite:///:memory:")
    scored = {
        "model_name": "baseline",
        "model_score": 0.95,
        "risk_percentile": 99.0,
        "risk_tier": "HIGH",
        "payload": {"Amount": 20.0},
    }
    with sessions() as session:
        record_realtime_transaction(session, transaction_ref="same-flagged", scored_row=scored)
    with sessions() as session:
        with pytest.raises(DuplicateTransactionError):
            record_realtime_transaction(session, transaction_ref="same-flagged", scored_row=scored)


def test_batch_case_persistence_retains_only_declared_model_features():
    sessions = init_database("sqlite:///:memory:")
    frame = pd.DataFrame({
        "transaction_id": ["privacy-test"],
        "Amount": [75.0],
        "V1": [0.5],
        "customer_email": ["customer@example.invalid"],
        "model_name": ["baseline"],
        "model_score": [0.9],
        "risk_percentile": [99.0],
        "risk_tier": ["HIGH"],
    })
    with sessions() as session:
        assert create_cases(session, frame, feature_columns=["Amount", "V1"]) == 1
        case = session.scalar(select(Case).where(Case.tenant_id == 1))
        assert case.payload == {"Amount": 75.0, "V1": 0.5}


def test_batch_transaction_references_are_namespaced_by_tenant():
    sessions = init_database("sqlite:///:memory:")
    from fraudlens.storage import create_tenant

    tenant_two_id = create_tenant(sessions, slug="tenant-two", name="Tenant Two")
    frame = pd.DataFrame({
        "transaction_id": ["same-csv-id"],
        "Amount": [75.0],
        "model_name": ["baseline"],
        "model_score": [0.9],
        "risk_percentile": [99.0],
        "risk_tier": ["HIGH"],
    })
    with sessions() as session:
        assert create_cases(session, frame, tenant_id=1) == 1
    with sessions() as session:
        assert create_cases(session, frame, tenant_id=tenant_two_id) == 1
    with sessions() as session:
        cases = session.scalars(select(Case).order_by(Case.id)).all()
        assert len(cases) == 2
        assert cases[0].tenant_id != cases[1].tenant_id
        assert cases[0].transaction_ref != cases[1].transaction_ref


def test_producer_credentials_are_stored_as_hashes_and_revocation_is_effective():
    from fraudlens.storage import (
        ProducerCredential,
        authenticate_producer,
        create_producer_credential,
        revoke_producer_credential,
    )

    sessions = init_database("sqlite:///:memory:")
    public_id, token = create_producer_credential(
        sessions,
        tenant_slug="default",
        name="Unit test producer",
    )
    with sessions() as session:
        credential = session.scalar(
            select(ProducerCredential).where(ProducerCredential.public_id == public_id)
        )
        assert credential is not None
        assert credential.token_hash != token
        assert len(credential.token_hash) == 64
    assert authenticate_producer(sessions, token)["public_id"] == public_id
    revoke_producer_credential(sessions, public_id)
    assert authenticate_producer(sessions, token) is None


def test_tenant_session_rejects_invalid_tenant_and_is_usable_on_sqlite():
    from fraudlens.storage import tenant_session

    sessions = init_database("sqlite:///:memory:")
    with pytest.raises(ValueError, match="tenant ID"):
        with tenant_session(sessions, 0):
            pass
    with tenant_session(sessions, 1) as session:
        assert session.scalar(select(Case.id)) is None


def test_realtime_transaction_rejects_replayed_issuer_source_record():
    sessions = init_database("sqlite:///:memory:")
    event_time = datetime.now(UTC).isoformat()
    provenance = {
        "source_system": "issuer-sandbox",
        "source_record_id": "issuer-record-replay-01",
        "source_version": "revision-1",
        "signing_key_id": "issuer-key-2027",
        "source_event_time": event_time,
        "source_schema_version": "issuer-v1",
        "source_signed_at": event_time,
        "fetched_at": event_time,
        "signature_verified": True,
    }
    scored = {
        "model_name": "logistic_regression",
        "model_score": 0.12,
        "risk_percentile": 30.0,
        "risk_tier": "LOW",
        "payload": {"Amount": 15.0},
    }

    with sessions() as session:
        first, case = record_realtime_transaction(
            session,
            transaction_ref="issuer-first-reference",
            scored_row=scored,
            tenant_id=1,
            producer_id="producer-replay-01",
            event_time=event_time,
            schema_version="issuer-v1",
            provenance=provenance,
        )
        assert first.id is not None
        assert first.provenance_verified is True
        assert case is None

    with sessions() as session:
        with pytest.raises(
            DuplicateTransactionError,
            match="source record was already processed",
        ):
            record_realtime_transaction(
                session,
                transaction_ref="issuer-second-reference",
                scored_row=scored,
                tenant_id=1,
                producer_id="producer-replay-01",
                event_time=event_time,
                schema_version="issuer-v1",
                provenance=provenance,
            )

    with sessions() as session:
        events = session.scalars(
            select(TransactionEvent).where(
                TransactionEvent.source_record_id == "issuer-record-replay-01"
            )
        ).all()
        assert len(events) == 1
        assert events[0].transaction_ref == "issuer-first-reference"
