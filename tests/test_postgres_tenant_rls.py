"""Live PostgreSQL tenant-isolation integration test.

Set FRAUDLENS_TEST_POSTGRES_URL to a dedicated non-superuser database owner.
The test deliberately queries tables without tenant WHERE clauses to verify RLS itself.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from fraudlens.security import create_local_user
from fraudlens.storage import (
    AuditEvent,
    Case,
    ConsumedEventReceipt,
    DuplicateTransactionError,
    FinancialInvestigation,
    FinancialInvestigationEvent,
    FinancialInvestigationFinding,
    ModelMonitoringRun,
    OutboxEvent,
    TransactionEvent,
    User,
    create_financial_investigation,
    create_tenant,
    init_database,
    record_realtime_transaction,
    tenant_session,
)


POSTGRES_URL = os.getenv("FRAUDLENS_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(
    not POSTGRES_URL,
    reason="Set FRAUDLENS_TEST_POSTGRES_URL to run live PostgreSQL RLS tests.",
)


def _scored(amount: float) -> dict:
    return {
        "model_name": "rls-test-model",
        "model_score": 0.99,
        "risk_percentile": 99.9,
        "risk_tier": "HIGH",
        "payload": {"Amount": amount},
    }


def test_postgres_rls_isolates_tenant_reads_and_writes():
    sessions = init_database(POSTGRES_URL)

    with sessions() as session:
        flags = session.execute(
            text(
                "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, "
                "has_schema_privilege(current_user, 'public', 'CREATE'), "
                "EXISTS ("
                "SELECT 1 FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'public' "
                "AND c.relname IN ('cases', 'transaction_events', 'audit_events', 'outbox_events', 'producer_access_tokens', 'consumed_event_receipts', 'model_shadow_predictions', 'transaction_label_events', 'model_monitoring_runs', 'model_monitoring_alerts', 'model_monitoring_alert_events', 'model_monitoring_notifications', 'financial_investigations', 'financial_investigation_findings', 'financial_investigation_events') "
                "AND (c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user) OR pg_has_role(current_user, c.relowner, 'MEMBER'))"
                ") "
                "FROM pg_roles WHERE rolname = current_user"
            )
        ).one()
        assert flags == (False, False, False, False, False, False)

    with sessions() as session:
        rls_tables = {
            row[0]: (row[1], row[2])
            for row in session.execute(
                text(
                    "SELECT relname, relrowsecurity, relforcerowsecurity "
                    "FROM pg_class WHERE relname IN ("
                    "'model_monitoring_runs', 'model_monitoring_alerts', "
                    "'model_monitoring_alert_events', 'model_monitoring_notifications', "
                    "'financial_investigations', 'financial_investigation_findings', "
                    "'financial_investigation_events')"
                )
            ).all()
        }
        assert set(rls_tables) == {
            "model_monitoring_runs",
            "model_monitoring_alerts",
            "model_monitoring_alert_events",
            "model_monitoring_notifications",
            "financial_investigations",
            "financial_investigation_findings",
            "financial_investigation_events",
        }
        assert all(rls and forced for rls, forced in rls_tables.values())

    suffix = uuid4().hex[:8]
    tenant_a_id = create_tenant(
        sessions,
        slug=f"rls-tenant-a-{suffix}",
        name="RLS Tenant A",
    )
    tenant_b_id = create_tenant(
        sessions,
        slug=f"rls-tenant-b-{suffix}",
        name="RLS Tenant B",
    )
    producer_a = "a" * 16
    producer_b = "b" * 16
    event_time = datetime.now(UTC).isoformat()

    create_local_user(
        sessions,
        username=f"rls-user-a-{suffix}",
        password="test-passphrase-strong-123",
        role="fraud_analyst",
        tenant_slug=f"rls-tenant-a-{suffix}",
    )
    create_local_user(
        sessions,
        username=f"rls-user-b-{suffix}",
        password="test-passphrase-strong-123",
        role="fraud_analyst",
        tenant_slug=f"rls-tenant-b-{suffix}",
    )
    report = {
        "report_version": "1.0",
        "dataset_fingerprint_sha256": "a" * 64,
        "overview": {"transaction_count": 1},
        "findings": [{
            "finding_id": "F-RLS-001",
            "code": "RLS_TEST",
            "category": "BEHAVIOURAL",
            "severity": "medium",
            "subject_type": "ACCOUNT",
            "subject_ref": "TEST-ACCOUNT",
            "description": "Tenant isolation fixture.",
            "transaction_refs": ["RLS-TXN"],
            "evidence": {"tenant_test": True},
            "priority_score": 50.0,
            "priority_band": "MEDIUM",
        }],
    }
    with tenant_session(sessions, tenant_a_id) as session:
        inv_a = create_financial_investigation(
            session,
            tenant_id=tenant_a_id,
            created_by_user_id=session.scalar(
                select(User.id).where(User.username == f"rls-user-a-{suffix}")
            ),
            actor=f"rls-user-a-{suffix}",
            title="RLS tenant A investigation",
            source_filename="tenant-a.csv",
            report=report,
        )
        inv_a_id = inv_a.id
        session.commit()
    with tenant_session(sessions, tenant_b_id) as session:
        user_b_id = session.scalar(select(User.id).where(User.username == f"rls-user-b-{suffix}"))
        inv_b = create_financial_investigation(
            session,
            tenant_id=tenant_b_id,
            created_by_user_id=user_b_id,
            actor=f"rls-user-b-{suffix}",
            title="RLS tenant B investigation",
            source_filename="tenant-b.csv",
            report=report,
        )
        inv_b_id = inv_b.id
        session.commit()
    with tenant_session(sessions, tenant_a_id) as session:
        assert {row.id for row in session.scalars(select(FinancialInvestigation)).all()} == {inv_a_id}
        assert {
            row.investigation_id
            for row in session.scalars(select(FinancialInvestigationFinding)).all()
        } == {inv_a_id}
        assert {
            row.investigation_id
            for row in session.scalars(select(FinancialInvestigationEvent)).all()
        } == {inv_a_id}
    with tenant_session(sessions, tenant_b_id) as session:
        assert {row.id for row in session.scalars(select(FinancialInvestigation)).all()} == {inv_b_id}
        assert {
            row.investigation_id
            for row in session.scalars(select(FinancialInvestigationFinding)).all()
        } == {inv_b_id}
        assert {
            row.investigation_id
            for row in session.scalars(select(FinancialInvestigationEvent)).all()
        } == {inv_b_id}

    from fraudlens.model_monitoring import persist_matured_label_drift_run

    monitoring_run_a = persist_matured_label_drift_run(
        sessions,
        {
            "tenant_id": tenant_a_id,
            "environment": "testing",
            "champion_model_version": None,
            "status": "NO_ACTIVE_CHAMPION",
            "evaluated_at": datetime.now(UTC).isoformat(),
            "alerts": [],
        },
        tenant_id=tenant_a_id,
        environment="testing",
    )
    persist_matured_label_drift_run(
        sessions,
        {
            "tenant_id": tenant_b_id,
            "environment": "testing",
            "champion_model_version": None,
            "status": "NO_ACTIVE_CHAMPION",
            "evaluated_at": datetime.now(UTC).isoformat(),
            "alerts": [],
        },
        tenant_id=tenant_b_id,
        environment="testing",
    )
    with tenant_session(sessions, tenant_a_id) as session:
        visible_runs = session.scalars(select(ModelMonitoringRun)).all()
        assert {row.id for row in visible_runs} == {monitoring_run_a["run_id"]}
        session.add(
            ModelMonitoringRun(
                id=str(uuid4()),
                tenant_id=tenant_b_id,
                environment="testing",
                status="CROSS_TENANT_WRITE",
                evaluated_at=datetime.now(UTC),
                report={},
                report_sha256="0" * 64,
            )
        )
        with pytest.raises(DBAPIError):
            session.flush()
        session.rollback()

    with tenant_session(sessions, tenant_a_id) as session:
        event_a, case_a = record_realtime_transaction(
            session,
            transaction_ref=f"t{tenant_a_id}:p{producer_a}:shared-event-{suffix}",
            scored_row=_scored(25.0),
            tenant_id=tenant_a_id,
            producer_id=producer_a,
            event_time=event_time,
            schema_version="rls-test-v1",
            provenance={
                "source_system": "issuer-sandbox",
                "source_record_id": f"source-record-{suffix}",
                "source_version": "v1",
                "signing_key_id": "issuer-key-1",
                "source_event_time": event_time,
                "source_schema_version": "rls-test-v1",
                "source_signed_at": event_time,
                "fetched_at": event_time,
                "signature_verified": True,
            },
        )
        assert case_a is not None

    # A changed client transaction reference cannot replay the same signed source record.
    with tenant_session(sessions, tenant_a_id) as session:
        with pytest.raises(DuplicateTransactionError):
            record_realtime_transaction(
                session,
                transaction_ref=f"t{tenant_a_id}:p{producer_a}:replayed-source-{suffix}",
                scored_row=_scored(26.0),
                tenant_id=tenant_a_id,
                producer_id=producer_a,
                event_time=event_time,
                schema_version="rls-test-v1",
                provenance={
                    "source_system": "issuer-sandbox",
                    "source_record_id": f"source-record-{suffix}",
                    "source_version": "v1",
                    "signing_key_id": "issuer-key-1",
                    "source_event_time": event_time,
                    "source_schema_version": "rls-test-v1",
                    "source_signed_at": event_time,
                    "fetched_at": event_time,
                    "signature_verified": True,
                },
            )

    with tenant_session(sessions, tenant_b_id) as session:
        event_b, case_b = record_realtime_transaction(
            session,
            transaction_ref=f"t{tenant_b_id}:p{producer_b}:shared-event-{suffix}",
            scored_row=_scored(75.0),
            tenant_id=tenant_b_id,
            producer_id=producer_b,
            event_time=event_time,
            schema_version="rls-test-v1",
        )
        assert case_b is not None

    # No explicit tenant filter: the database must enforce visibility.
    with tenant_session(sessions, tenant_a_id) as session:
        cases = session.scalars(select(Case)).all()
        events = session.scalars(select(TransactionEvent)).all()
        audits = session.scalars(select(AuditEvent)).all()
        outbox = session.scalars(select(OutboxEvent)).all()
        receipts = session.scalars(select(ConsumedEventReceipt)).all()
        assert len(outbox) == 1
        assert outbox[0].tenant_id == tenant_a_id
        assert receipts == []
        assert {item.id for item in cases} == {case_a.id}
        assert {item.id for item in events} == {event_a.id}
        assert {item.case_id for item in audits} == {case_a.id}
        stored_event = session.get(TransactionEvent, event_a.id)
        assert stored_event is not None
        assert stored_event.schema_version == "rls-test-v1"
        assert stored_event.event_time is not None
        assert stored_event.provenance_verified is True
        assert stored_event.source_record_id == f"source-record-{suffix}"

    # Consumer receipts are also protected by database-enforced tenant RLS.
    with tenant_session(sessions, tenant_a_id) as session:
        session.add(
            ConsumedEventReceipt(
                tenant_id=tenant_b_id,
                consumer_group="fraudlens-workers",
                event_id=f"cross-{suffix}",
                event_type="transaction.scored",
                payload_hash="f" * 64,
            )
        )
        with pytest.raises(DBAPIError):
            session.flush()
        session.rollback()

    # A tenant-A transaction must not be able to write a tenant-B case.
    with tenant_session(sessions, tenant_a_id) as session:
        session.add(
            Case(
                transaction_ref=f"t{tenant_b_id}:manual-cross-tenant-write",
                tenant_id=tenant_b_id,
                model_name="rls-test-model",
                model_score=0.99,
                risk_percentile=99.9,
                risk_tier="HIGH",
                payload={"Amount": 99.0},
            )
        )
        with pytest.raises(DBAPIError):
            session.flush()
        session.rollback()

    # Outbox rows are tenant-isolated and cannot be written into another tenant.
    with tenant_session(sessions, tenant_a_id) as session:
        session.add(
            OutboxEvent(
                tenant_id=tenant_b_id,
                event_type="cross.tenant.test",
                payload={"test": True},
                status="pending",
            )
        )
        with pytest.raises(DBAPIError):
            session.flush()
        session.rollback()

    # Repeat for tenant B and assert there is no cross-tenant visibility.
    with tenant_session(sessions, tenant_b_id) as session:
        cases = session.scalars(select(Case)).all()
        events = session.scalars(select(TransactionEvent)).all()
        audits = session.scalars(select(AuditEvent)).all()
        outbox = session.scalars(select(OutboxEvent)).all()
        receipts = session.scalars(select(ConsumedEventReceipt)).all()
        assert len(outbox) == 1
        assert outbox[0].tenant_id == tenant_b_id
        assert receipts == []
        assert {item.id for item in cases} == {case_b.id}
        assert {item.id for item in events} == {event_b.id}
        assert {item.case_id for item in audits} == {case_b.id}


def test_postgres_model_registry_guards_direct_sql_state_changes():
    from datetime import UTC, datetime

    from sqlalchemy.exc import DBAPIError

    from fraudlens.model_registry import (
        _append_event,
        approve_model_version,
        deploy_approved_model,
    )
    from fraudlens.security import create_local_user
    from fraudlens.storage import ModelDeployment, ModelVersion, User

    sessions = init_database(POSTGRES_URL)
    suffix = uuid4().hex[:10]
    engineer_name = f"pg-model-engineer-{suffix}"
    admin_name = f"pg-model-admin-{suffix}"
    create_local_user(
        sessions,
        username=engineer_name,
        password="postgres-model-engineer-strong-password",
        role="platform_ml_engineer",
    )
    create_local_user(
        sessions,
        username=admin_name,
        password="postgres-model-admin-strong-password",
        role="platform_security_admin",
    )
    with sessions() as session:
        engineer = session.scalar(select(User).where(User.username == engineer_name))
        admin = session.scalar(select(User).where(User.username == admin_name))
        engineer_id = engineer.id
        admin_id = admin.id

    candidate_a = f"{uuid4().hex}{uuid4().hex}"
    candidate_b = f"{uuid4().hex}{uuid4().hex}"
    with sessions() as session:
        session.add_all(
            [
                ModelVersion(
                    model_version=candidate_a,
                    artifact_sha256=candidate_a,
                    manifest_sha256="a" * 64,
                    artifact_relative_path=f"registry/{candidate_a}/model_bundle.joblib",
                    artifact_size_bytes=1024,
                    training_run_id=f"run-{suffix}",
                    dataset_sha256="b" * 64,
                    feature_schema_version="postgres-test-v1",
                    champion_model="test_model",
                    test_metrics={
                        "test_model": {
                            "average_precision": 0.5,
                            "roc_auc": 0.8,
                            "brier_score": 0.12,
                            "log_loss": 0.38,
                        }
                    },
                    status="CANDIDATE",
                    registered_by_user_id=engineer_id,
                    registration_reason="PostgreSQL integration test candidate A.",
                ),
                ModelVersion(
                    model_version=candidate_b,
                    artifact_sha256=candidate_b,
                    manifest_sha256="c" * 64,
                    artifact_relative_path=f"registry/{candidate_b}/model_bundle.joblib",
                    artifact_size_bytes=1024,
                    training_run_id=f"run-{suffix}-b",
                    dataset_sha256="d" * 64,
                    feature_schema_version="postgres-test-v1",
                    champion_model="test_model",
                    test_metrics={
                        "test_model": {
                            "average_precision": 0.6,
                            "roc_auc": 0.82,
                            "brier_score": 0.11,
                            "log_loss": 0.36,
                        }
                    },
                    status="CANDIDATE",
                    registered_by_user_id=engineer_id,
                    registration_reason="PostgreSQL integration test candidate B.",
                ),
            ]
        )
        session.commit()

    with sessions() as session:
        unreviewed = session.get(ModelVersion, candidate_a)
        unreviewed.status = "APPROVED"
        unreviewed.approved_by_user_id = admin_id
        unreviewed.approved_at = datetime.now(UTC)
        with pytest.raises(DBAPIError):
            session.commit()
        session.rollback()

    with sessions() as session:
        immutable = session.get(ModelVersion, candidate_a)
        immutable.artifact_sha256 = "e" * 64
        with pytest.raises(DBAPIError):
            session.commit()
        session.rollback()

    approve_model_version(
        sessions,
        candidate_a,
        actor_user_id=admin_id,
        rationale="PostgreSQL integration approval uses the audited governance service.",
    )

    bad_metrics_version = f"{uuid4().hex}{uuid4().hex}"
    with sessions() as session:
        session.add(
            ModelVersion(
                model_version=bad_metrics_version,
                artifact_sha256=bad_metrics_version,
                manifest_sha256="f" * 64,
                artifact_relative_path=f"registry/{bad_metrics_version}/model_bundle.joblib",
                artifact_size_bytes=1024,
                training_run_id=f"run-{suffix}-bad",
                dataset_sha256="e" * 64,
                feature_schema_version="postgres-test-v1",
                champion_model="test_model",
                test_metrics={},
                status="CANDIDATE",
                registered_by_user_id=engineer_id,
                registration_reason="PostgreSQL negative control missing held-out bootstrap metrics.",
            )
        )
        session.commit()
    approve_model_version(
        sessions,
        bad_metrics_version,
        actor_user_id=admin_id,
        rationale="Approval must not bypass the signed held-out bootstrap metric requirement.",
    )
    with sessions() as session:
        with pytest.raises(DBAPIError):
            _append_event(
                session,
                action="BOOTSTRAP",
                model_version_id=bad_metrics_version,
                actor_user_id=admin_id,
                rationale="Direct bootstrap attempt without signed held-out metrics.",
                environment=f"bad-{suffix}",
                previous_model_version_id=None,
                new_model_version_id=bad_metrics_version,
            )
            session.commit()
        session.rollback()

    with sessions() as session:
        session.add(
            ModelDeployment(
                environment=f"deny-{suffix}",
                active_model_version_id=candidate_a,
                updated_by_user_id=admin_id,
            )
        )
        with pytest.raises(DBAPIError):
            session.commit()
        session.rollback()

    with sessions() as session:
        occupied = {
            row.environment
            for row in session.scalars(select(ModelDeployment)).all()
            if row.active_model_version_id is not None
        }
    environment = next(
        (value for value in ("development", "testing", "production") if value not in occupied),
        None,
    )
    assert environment is not None, "The PostgreSQL guard test requires one unused supported environment."
    deploy_approved_model(
        sessions,
        candidate_a,
        environment=environment,
        actor_user_id=admin_id,
        rationale="Deploy the approved model through the audited PostgreSQL service path.",
    )

    with sessions() as session:
        with pytest.raises(DBAPIError):
            _append_event(
                session,
                action="ROLLBACK",
                model_version_id=candidate_a,
                actor_user_id=admin_id,
                rationale="Direct rollback attempt omits the active predecessor.",
                environment=environment,
                previous_model_version_id=None,
                new_model_version_id=candidate_a,
            )
            session.commit()
        session.rollback()

    with sessions() as session:
        deployment = session.get(ModelDeployment, environment)
        deployment.active_model_version_id = candidate_b
        with pytest.raises(DBAPIError):
            session.commit()
        session.rollback()
