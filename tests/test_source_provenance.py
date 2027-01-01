from __future__ import annotations

from datetime import UTC, datetime

import pytest

from fraudlens.storage import (
    DuplicateTransactionError,
    TransactionEvent,
    create_tenant,
    init_database,
    record_realtime_transaction,
)


def _scored_row():
    return {
        "model_name": "signed-lineage-test",
        "model_score": 0.99,
        "risk_percentile": 99.0,
        "risk_tier": "HIGH",
        "payload": {"Amount": 100.0},
    }


def _provenance():
    now = datetime.now(UTC).isoformat()
    return {
        "source_system": "issuer-sandbox",
        "source_record_id": "issuer-record-12345",
        "source_version": "v7",
        "signing_key_id": "issuer-ed25519-1",
        "source_event_time": now,
        "source_schema_version": "issuer-v1",
        "source_signed_at": now,
        "fetched_at": now,
        "signature_verified": True,
    }


def test_verified_source_lineage_is_persisted_and_unique_per_tenant_producer():
    sessions = init_database("sqlite:///:memory:")
    provenance = _provenance()
    event_time = provenance["source_event_time"]

    with sessions() as session:
        event, case = record_realtime_transaction(
            session,
            transaction_ref="t1:paaaaaaaaaaaaaaaa:txn-1",
            scored_row=_scored_row(),
            tenant_id=1,
            producer_id="a" * 16,
            event_time=event_time,
            schema_version="issuer-v1",
            provenance=provenance,
        )
        event_id = event.id
        case_id = case.id

    with sessions() as session:
        event = session.get(TransactionEvent, event_id)
        assert event.provenance_verified is True
        assert event.source_system == "issuer-sandbox"
        assert event.source_record_id == "issuer-record-12345"
        assert event.source_version == "v7"
        assert event.source_key_id == "issuer-ed25519-1"
        assert event.provenance["signature_verified"] is True
        assert event.case_id == case_id

    # The same upstream source record cannot be replayed under a different caller transaction ID.
    with sessions() as session:
        with pytest.raises(DuplicateTransactionError):
            record_realtime_transaction(
                session,
                transaction_ref="t1:paaaaaaaaaaaaaaaa:txn-2",
                scored_row=_scored_row(),
                tenant_id=1,
                producer_id="a" * 16,
                event_time=event_time,
                schema_version="issuer-v1",
                provenance=provenance,
            )


def test_same_upstream_source_record_can_be_used_by_another_tenant():
    sessions = init_database("sqlite:///:memory:")
    provenance = _provenance()
    tenant_two_id = create_tenant(
        sessions,
        slug="lineage-tenant-two",
        name="Lineage Tenant Two",
    )
    with sessions() as session:
        record_realtime_transaction(
            session,
            transaction_ref="t1:paaaaaaaaaaaaaaaa:tenant1",
            scored_row=_scored_row(),
            tenant_id=1,
            producer_id="a" * 16,
            event_time=provenance["source_event_time"],
            schema_version="issuer-v1",
            provenance=provenance,
        )
    with sessions() as session:
        event, _case = record_realtime_transaction(
            session,
            transaction_ref=f"t{tenant_two_id}:pbbbbbbbbbbbbbbbb:tenant2",
            scored_row=_scored_row(),
            tenant_id=tenant_two_id,
            producer_id="b" * 16,
            event_time=provenance["source_event_time"],
            schema_version="issuer-v1",
            provenance=provenance,
        )
        assert event.source_record_id == "issuer-record-12345"
