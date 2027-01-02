"""Security, producer identity and tenant-isolation tests for the Flask API."""

from datetime import UTC, datetime
from pathlib import Path

import joblib
import numpy as np
import pytest
from sqlalchemy import func, select

from fraudlens.config import Settings
from fraudlens.storage import (
    Case,
    OutboxEvent,
    ProducerCredential,
    TransactionEvent,
    TransactionLabelEvent,
    create_producer_credential,
    create_tenant,
    revoke_producer_credential,
)


class AmountProbabilityModel:
    def predict_proba(self, X):
        score = np.clip(X["Amount"].to_numpy(dtype=float) / 100.0, 0.0, 1.0)
        return np.column_stack([1.0 - score, score])


class FactsFeatureProvider:
    """Test stand-in for a trusted enrichment adapter."""

    def build_features(self, *, tenant_id, producer_id, transaction_id, facts, event_time, schema_version):
        assert tenant_id > 0
        assert producer_id
        assert event_time
        assert schema_version == "legacy-pca-v1"
        return {"Amount": facts["normalized_amount"], "Time": facts["event_time_seconds"]}


class QueueFillingFeatureProvider:
    """Fill the queue after the early check to exercise the final admission gate."""

    session_factory = None

    def build_features(self, *, tenant_id, producer_id, transaction_id, facts, event_time, schema_version):
        with self.session_factory() as session:
            session.add(
                OutboxEvent(
                    tenant_id=tenant_id,
                    event_type="test.queue_filled_during_enrichment",
                    payload={"test": True},
                    status="pending",
                    attempts=0,
                    available_at=datetime.now(UTC),
                )
            )
            session.commit()
        return {"Amount": 90.0, "Time": 20.0}


def make_test_app(tmp_path: Path, feature_provider=None, *, max_pending_outbox_events: int = 10_000):
    pytest.importorskip("flask")
    pytest.importorskip("flask_login")
    pytest.importorskip("flask_wtf")
    pytest.importorskip("flask_limiter")
    from fraudlens.security import create_local_user
    from fraudlens.web.app import create_app

    bundle_path = tmp_path / "bundle.joblib"
    joblib.dump(
        {
            "format_version": 1,
            "champion": "baseline",
            "models": {"baseline": AmountProbabilityModel()},
            "feature_columns": ["Amount", "Time"],
            "target_column": "Class",
            "thresholds": {"baseline": 0.5},
            "validation_scores": {"baseline": np.array([0.05, 0.1, 0.2, 0.3, 0.6, 0.8])},
            "validation_quantiles": {"baseline": [0.2, 0.5, 0.8]},
            "background_features": None,
            "feature_schema_version": "legacy-pca-v1",
        },
        bundle_path,
    )
    settings = Settings(
        data_dir=tmp_path / "data",
        artifact_dir=tmp_path / "artifacts",
        report_dir=tmp_path / "reports",
        model_bundle=bundle_path,
        database_url=f"sqlite:///{tmp_path / 'fraudlens.sqlite'}",
        secret_key="test-secret-only",
        environment="testing",
        max_pending_outbox_events=max_pending_outbox_events,
    )
    app = create_app(settings, feature_provider=feature_provider)
    app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    create_local_user(
        app.extensions["fraudlens_session_factory"],
        username="test-analyst",
        password="test-passphrase-strong-123",
        role="fraud_analyst",
    )
    public_id, token = issue_producer(app, tenant_slug="default", name="default producer")
    app.extensions["test_producer"] = {"public_id": public_id, "token": token}
    return app


def issue_producer(app, *, tenant_slug: str, name: str):
    return create_producer_credential(
        app.extensions["fraudlens_session_factory"],
        tenant_slug=tenant_slug,
        name=name,
    )


def envelope(transaction_id: str, amount: float = 90.0) -> dict:
    return {
        "transaction_id": transaction_id,
        "event_time": datetime.now(UTC).isoformat(),
        "schema_version": "legacy-pca-v1",
        "features": {"Amount": amount, "Time": 20},
        "scenario": "test-synthetic-event",
    }


def post_as_producer(client, token: str, payload: dict):
    return client.post(
        "/api/transactions",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )


def sign_in(client, username="test-analyst", password="test-passphrase-strong-123"):
    response = client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=False,
    )
    assert response.status_code == 302


def test_ingestion_requires_an_individually_issued_producer_credential(tmp_path: Path):
    app = make_test_app(tmp_path)
    client = app.test_client()
    token = app.extensions["test_producer"]["token"]

    anonymous = client.post("/api/transactions", json=envelope("auth-test-001"))
    assert anonymous.status_code == 401
    assert anonymous.get_json()["code"] == "UNAUTHORIZED"

    invalid = post_as_producer(client, "flp_0000000000000000_not-a-valid-secret", envelope("auth-test-002"))
    assert invalid.status_code == 401

    response = post_as_producer(client, token, envelope("auth-test-003"))
    assert response.status_code == 201
    result = response.get_json()
    assert result["transaction_id"] == "auth-test-003"
    assert result["risk_tier"] == "HIGH"
    with app.extensions["fraudlens_session_factory"]() as session:
        event = session.scalar(
            select(TransactionEvent).where(
                TransactionEvent.producer_id == app.extensions["test_producer"]["public_id"],
                TransactionEvent.transaction_ref.like("t%:p%:auth-test-003"),
            )
        )
        assert event is not None
        assert event.event_time is not None
        assert event.schema_version == "legacy-pca-v1"
    assert "model_score" not in result
    assert "risk_percentile" not in result
    assert "decision_threshold" not in result


def test_same_transaction_id_is_scoped_by_tenant_and_producer(tmp_path: Path):
    app = make_test_app(tmp_path)
    client = app.test_client()
    sessions = app.extensions["fraudlens_session_factory"]
    token_a = app.extensions["test_producer"]["token"]

    create_tenant(sessions, slug="tenant-two", name="Tenant Two")
    from fraudlens.security import create_local_user

    create_local_user(
        sessions,
        username="tenant-two-user",
        password="tenant-two-passphrase-strong-456",
        role="fraud_analyst",
        tenant_slug="tenant-two",
    )
    public_b, token_b = issue_producer(app, tenant_slug="tenant-two", name="tenant two producer")
    public_a2, token_a2 = issue_producer(app, tenant_slug="default", name="second default producer")

    # Identical external transaction IDs must not collide across either tenant or producer.
    event_a = post_as_producer(client, token_a, envelope("shared-transaction-001"))
    event_b = post_as_producer(client, token_b, envelope("shared-transaction-001"))
    event_a2 = post_as_producer(client, token_a2, envelope("shared-transaction-001"))
    assert event_a.status_code == event_b.status_code == event_a2.status_code == 201

    duplicate = post_as_producer(client, token_a, envelope("shared-transaction-001", amount=10))
    assert duplicate.status_code == 409

    sign_in(client)
    summary_a = client.get("/api/realtime/summary").get_json()
    assert summary_a["total_transactions"] == 2
    assert summary_a["open_cases"] == 2

    other_client = app.test_client()
    sign_in(
        other_client,
        username="tenant-two-user",
        password="tenant-two-passphrase-strong-456",
    )
    summary_b = other_client.get("/api/realtime/summary").get_json()
    assert summary_b["total_transactions"] == 1
    assert summary_b["open_cases"] == 1

    case_a_id = event_a.get_json()["case_id"]
    cross_tenant_read = other_client.get(f"/cases/{case_a_id}")
    assert cross_tenant_read.status_code == 302
    cross_tenant_write = other_client.post(
        f"/cases/{case_a_id}/review",
        data={"status": "CONFIRMED_FRAUD", "notes": "cross tenant attempt"},
    )
    assert cross_tenant_write.status_code == 302

    with sessions() as session:
        case_a = session.scalar(select(Case).where(Case.id == case_a_id))
        assert case_a is not None
        assert case_a.status == "NEW"
        assert case_a.tenant_id != session.scalar(
            select(Case.tenant_id).where(Case.id == event_b.get_json()["case_id"])
        )


def test_producer_tokens_are_hashed_and_revocable(tmp_path: Path):
    app = make_test_app(tmp_path)
    public_id, token = issue_producer(app, tenant_slug="default", name="revoke test")
    sessions = app.extensions["fraudlens_session_factory"]

    with sessions() as session:
        credential = session.scalar(
            select(ProducerCredential).where(ProducerCredential.public_id == public_id)
        )
        assert credential is not None
        assert credential.token_hash != token
        assert len(credential.token_hash) == 64

    client = app.test_client()
    assert post_as_producer(client, token, envelope("revoke-before")).status_code == 201
    revoke_producer_credential(sessions, public_id)
    rejected = post_as_producer(client, token, envelope("revoke-after"))
    assert rejected.status_code == 401


def test_server_side_feature_provider_receives_authenticated_facts_and_identity(tmp_path: Path):
    app = make_test_app(tmp_path, feature_provider=FactsFeatureProvider())
    token = app.extensions["test_producer"]["token"]
    client = app.test_client()
    payload = {
        "transaction_id": "facts-contract-001",
        "event_time": datetime.now(UTC).isoformat(),
        "schema_version": "legacy-pca-v1",
        "facts": {"normalized_amount": 90, "event_time_seconds": 20},
    }
    response = post_as_producer(client, token, payload)
    assert response.status_code == 201
    assert response.get_json()["risk_tier"] == "HIGH"


def test_development_vector_api_rejects_invalid_envelope_and_sensitive_facts(tmp_path: Path):
    app = make_test_app(tmp_path)
    token = app.extensions["test_producer"]["token"]
    client = app.test_client()

    missing_time = post_as_producer(
        client,
        token,
        {"transaction_id": "missing-time", "schema_version": "v1", "features": {"Amount": 90, "Time": 20}},
    )
    assert missing_time.status_code == 400

    prohibited = post_as_producer(
        client,
        token,
        {
            "transaction_id": "sensitive-facts",
            "event_time": datetime.now(UTC).isoformat(),
            "schema_version": "v1",
            "facts": {"card_number": "4111111111111111"},
        },
    )
    assert prohibited.status_code == 400


def test_investigator_routes_require_login_and_role(tmp_path: Path):
    app = make_test_app(tmp_path)
    client = app.test_client()
    assert client.get("/").status_code == 302
    assert client.get("/api/realtime/summary").status_code == 401

    sign_in(client)
    assert client.get("/").status_code == 200
    assert client.get("/api/realtime/summary").status_code == 200
    response = client.get("/api/ready")
    assert response.status_code in {200, 503}


def test_secure_headers_are_set(tmp_path: Path):
    client = make_test_app(tmp_path).test_client()
    response = client.get("/api/health")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]


def test_auditor_cannot_change_investigation_status(tmp_path: Path):
    from fraudlens.security import create_local_user

    app = make_test_app(tmp_path)
    sessions = app.extensions["fraudlens_session_factory"]
    create_local_user(
        sessions,
        username="test-auditor",
        password="auditor-passphrase-strong-456",
        role="auditor",
    )
    client = app.test_client()
    sign_in(client)
    client.post("/logout")
    sign_in(
        client,
        username="test-auditor",
        password="auditor-passphrase-strong-456",
    )
    denied = client.post(
        "/cases/1/review",
        data={"status": "CONFIRMED_FRAUD", "notes": "not allowed"},
    )
    assert denied.status_code == 403


def test_api_enforces_body_limit_even_with_chunked_style_missing_length(tmp_path: Path):
    app = make_test_app(tmp_path)
    client = app.test_client()
    token = app.extensions["test_producer"]["token"]
    payload = {"padding": "x" * (1024 * 1024 + 10)}
    response = post_as_producer(client, token, payload)
    assert response.status_code == 413
    assert response.get_json()["code"] == "PAYLOAD_TOO_LARGE"


def test_api_rejects_non_json_content_type(tmp_path: Path):
    app = make_test_app(tmp_path)
    client = app.test_client()
    token = app.extensions["test_producer"]["token"]
    response = client.post(
        "/api/transactions",
        data='{"transaction_id":"not-json-content-type"}',
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 415



def test_ingestion_applies_tenant_outbox_backpressure(tmp_path: Path):
    app = make_test_app(tmp_path, max_pending_outbox_events=1)
    client = app.test_client()
    token = app.extensions["test_producer"]["token"]

    first = post_as_producer(client, token, envelope("backpressure-001"))
    assert first.status_code == 201

    blocked = post_as_producer(client, token, envelope("backpressure-002"))
    assert blocked.status_code == 503
    assert blocked.get_json()["code"] == "BACKPRESSURE"
    assert blocked.headers["Retry-After"] == "5"


def test_operations_summary_is_admin_only_and_reports_tenant_queue(tmp_path: Path):
    from fraudlens.security import create_local_user

    app = make_test_app(tmp_path)
    sessions = app.extensions["fraudlens_session_factory"]
    producer = app.extensions["test_producer"]["token"]
    client = app.test_client()

    assert client.get("/api/ops/summary").status_code == 401
    sign_in(client)
    assert client.get("/api/ops/summary").status_code == 403

    scored = post_as_producer(client, producer, envelope("ops-queue-001"))
    assert scored.status_code == 201

    create_local_user(
        sessions,
        username="ops-security-admin",
        password="ops-admin-passphrase-strong-789",
        role="security_admin",
    )
    admin = app.test_client()
    sign_in(
        admin,
        username="ops-security-admin",
        password="ops-admin-passphrase-strong-789",
    )
    response = admin.get("/api/ops/summary")
    assert response.status_code == 200
    summary = response.get_json()
    assert summary["status"] == "healthy"
    assert summary["outbox"]["pending"] == 1
    assert summary["outbox"]["backlog"] == 1
    assert summary["outbox"]["limit"] == 10_000
    assert summary["consumer_receipts"] == 0
    assert summary["alerts"] == []



def test_broker_metrics_reports_stream_groups_and_closes_connection(monkeypatch):
    from fraudlens.web import app as web_module

    class FakeRedis:
        closed = False

        def ping(self):
            return True

        def exists(self, key):
            return key == "fraudlens:events"

        def xinfo_groups(self, _stream):
            return [
                {
                    "name": "fraudlens-workers",
                    "consumers": 2,
                    "pending": 3,
                    "last-delivered-id": "1700000000000-0",
                }
            ]

        def xpending_range(self, stream, group, min, max, count, idle):
            assert stream == "fraudlens:events"
            assert group == "fraudlens-workers"
            assert min == "-"
            assert max == "+"
            assert count == 100
            assert idle == 300_000
            return [
                {"time_since_delivered": 360_000, "times_delivered": 4},
                {"time_since_delivered": 420_000, "times_delivered": 6},
            ]

        def xlen(self, stream):
            return {
                "fraudlens:events": 42,
                "fraudlens:events:dead": 2,
                "fraudlens:events:consumer-dead": 1,
            }[stream]

        def close(self):
            self.closed = True

    fake = FakeRedis()
    class FakeRedisFactory:
        @staticmethod
        def from_url(url, **kwargs):
            assert url == "rediss://broker.example:6379/1"
            assert kwargs["decode_responses"] is True
            assert kwargs["socket_timeout"] == 2.0
            return fake

    import redis
    monkeypatch.setattr(redis, "Redis", FakeRedisFactory)

    result = web_module._broker_metrics("rediss://broker.example:6379/1")
    assert result["status"] == "connected"
    assert result["stream_length"] == 42
    assert result["publisher_dead_letter_length"] == 2
    assert result["consumer_dead_letter_length"] == 1
    assert result["pending_messages"] == 3
    assert result["scope"] == "shared_broker_global"
    assert result["consumer_groups"][0]["name"] == "fraudlens-workers"
    assert result["consumer_groups"][0]["pending_age_status"] == "available"
    assert result["consumer_groups"][0]["stale_pending_sample_count"] == 2
    assert result["consumer_groups"][0]["max_sampled_pending_idle_ms"] == 420_000
    assert fake.closed is True


def test_broker_metrics_does_not_expose_connection_details():
    from fraudlens.web.app import _broker_metrics

    assert _broker_metrics(None) == {"status": "not_configured"}



def test_final_backpressure_gate_rechecks_after_feature_enrichment(tmp_path: Path):
    provider = QueueFillingFeatureProvider()
    app = make_test_app(
        tmp_path,
        feature_provider=provider,
        max_pending_outbox_events=1,
    )
    provider.session_factory = app.extensions["fraudlens_session_factory"]
    client = app.test_client()
    token = app.extensions["test_producer"]["token"]

    response = post_as_producer(client, token, envelope("final-backpressure-001"))
    assert response.status_code == 503
    assert response.get_json()["code"] == "BACKPRESSURE"
    assert response.headers["Retry-After"] == "5"

    with provider.session_factory() as session:
        assert session.scalar(select(TransactionEvent.id)) is None
        assert session.scalar(select(func.count(OutboxEvent.id))) == 1


def test_operations_summary_emits_stalled_consumer_and_dlq_alerts(tmp_path: Path, monkeypatch):
    from fraudlens.security import create_local_user
    from fraudlens.web import app as web_module

    app = make_test_app(tmp_path)
    sessions = app.extensions["fraudlens_session_factory"]
    create_local_user(
        sessions,
        username="ops-alert-admin",
        password="ops-alert-admin-passphrase-987",
        role="security_admin",
    )
    admin = app.test_client()
    sign_in(
        admin,
        username="ops-alert-admin",
        password="ops-alert-admin-passphrase-987",
    )
    monkeypatch.setattr(
        web_module,
        "_broker_metrics",
        lambda _url: {
            "status": "connected",
            "scope": "shared_broker_global",
            "publisher_dead_letter_length": 2,
            "consumer_dead_letter_length": 1,
            "consumer_groups": [
                {
                    "name": "fraudlens-workers",
                    "pending": 3,
                    "pending_age_status": "available",
                    "stale_pending_sample_count": 1,
                    "max_sampled_pending_idle_ms": 360_000,
                }
            ],
        },
    )

    response = admin.get("/api/ops/summary")
    assert response.status_code == 200
    summary = response.get_json()
    assert summary["status"] == "degraded"
    assert "PUBLISHER_DLQ_NOT_EMPTY" in summary["alerts"]
    assert "CONSUMER_DLQ_NOT_EMPTY" in summary["alerts"]
    assert "CONSUMER_MESSAGES_STALLED" in summary["alerts"]


def test_operations_summary_warns_when_pending_age_metrics_are_unavailable(
    tmp_path: Path, monkeypatch
):
    from fraudlens.security import create_local_user
    from fraudlens.web import app as web_module

    app = make_test_app(tmp_path)
    sessions = app.extensions["fraudlens_session_factory"]
    create_local_user(
        sessions,
        username="ops-metric-admin",
        password="ops-metric-admin-passphrase-987",
        role="security_admin",
    )
    admin = app.test_client()
    sign_in(
        admin,
        username="ops-metric-admin",
        password="ops-metric-admin-passphrase-987",
    )
    monkeypatch.setattr(
        web_module,
        "_broker_metrics",
        lambda _url: {
            "status": "connected",
            "scope": "shared_broker_global",
            "publisher_dead_letter_length": 0,
            "consumer_dead_letter_length": 0,
            "consumer_groups": [
                {
                    "name": "fraudlens-workers",
                    "pending": 1,
                    "pending_age_status": "unavailable",
                    "stale_pending_sample_count": 0,
                    "max_sampled_pending_idle_ms": None,
                }
            ],
        },
    )

    response = admin.get("/api/ops/summary")
    assert response.status_code == 200
    summary = response.get_json()
    assert summary["status"] == "degraded"
    assert "CONSUMER_PENDING_AGE_UNAVAILABLE" in summary["alerts"]


def test_final_outcome_requires_senior_reviewer_and_records_label_revisions(tmp_path: Path):
    from fraudlens.security import create_local_user

    app = make_test_app(tmp_path)
    sessions = app.extensions["fraudlens_session_factory"]
    producer = app.extensions["test_producer"]["token"]
    client = app.test_client()

    scored = post_as_producer(client, producer, envelope("final-label-review-001", amount=92.0))
    assert scored.status_code == 201
    case_id = scored.get_json()["case_id"]
    assert case_id is not None

    sign_in(client)
    blocked = client.post(
        f"/cases/{case_id}/review",
        data={
            "status": "CONFIRMED_FRAUD",
            "notes": "Issuer evidence supports the final fraud classification.",
        },
    )
    assert blocked.status_code == 302
    with sessions() as session:
        assert session.scalar(select(func.count(TransactionLabelEvent.id))) == 0

    create_local_user(
        sessions,
        username="senior-reviewer",
        password="senior-reviewer-strong-password",
        role="senior_investigator",
    )
    reviewer = app.test_client()
    sign_in(
        reviewer,
        username="senior-reviewer",
        password="senior-reviewer-strong-password",
    )
    confirmed = reviewer.post(
        f"/cases/{case_id}/review",
        data={
            "status": "CONFIRMED_FRAUD",
            "notes": "Issuer response and investigator evidence support confirmed fraud.",
        },
    )
    assert confirmed.status_code == 302
    corrected = reviewer.post(
        f"/cases/{case_id}/review",
        data={
            "status": "FALSE_POSITIVE",
            "notes": "New settlement evidence corrected the earlier fraud adjudication.",
        },
    )
    assert corrected.status_code == 302

    with sessions() as session:
        rows = session.scalars(
            select(TransactionLabelEvent).order_by(TransactionLabelEvent.revision.asc())
        ).all()
        assert [row.label_code for row in rows] == ["CONFIRMED_FRAUD", "FALSE_POSITIVE"]
        assert [row.revision for row in rows] == [1, 2]
        assert rows[0].label is True
        assert rows[1].label is False
        assert rows[0].tenant_id == rows[1].tenant_id



def test_matured_label_drift_endpoint_requires_platform_model_governance_role(tmp_path: Path):
    app = make_test_app(tmp_path)
    sessions = app.extensions["fraudlens_session_factory"]
    from fraudlens.security import create_local_user

    create_local_user(
        sessions,
        username="platform-monitor",
        password="platform-monitor-passphrase-strong-789",
        role="platform_ml_engineer",
    )

    anonymous_client = app.test_client()
    assert anonymous_client.get("/api/models/monitoring/delayed-label-drift").status_code == 401

    platform_client = app.test_client()
    sign_in(
        platform_client,
        username="platform-monitor",
        password="platform-monitor-passphrase-strong-789",
    )
    response = platform_client.get("/api/models/monitoring/delayed-label-drift")
    assert response.status_code == 200
    assert response.get_json()["status"] == "NO_ACTIVE_CHAMPION"
    assert response.get_json()["alerts"] == []

    investigator_client = app.test_client()
    sign_in(investigator_client)
    forbidden = investigator_client.get("/api/models/monitoring/delayed-label-drift")
    assert forbidden.status_code == 403



def test_monitoring_alert_apis_require_platform_role_and_record_operator_rationale(
    tmp_path: Path,
    monkeypatch,
):
    app = make_test_app(tmp_path)
    sessions = app.extensions["fraudlens_session_factory"]
    import fraudlens.web.app as web_app_module
    from fraudlens.security import create_local_user

    create_local_user(
        sessions,
        username="platform-alert-operator",
        password="platform-alert-operator-strong-password",
        role="platform_ml_engineer",
    )
    captured = []

    def fake_transition(_sessions, **kwargs):
        captured.append(kwargs)
        return {
            "id": kwargs["alert_id"],
            "status": kwargs["action"],
            "acknowledgement_rationale": (
                kwargs["rationale"] if kwargs["action"] == "ACKNOWLEDGED" else None
            ),
            "resolution_rationale": (
                kwargs["rationale"] if kwargs["action"] == "RESOLVED" else None
            ),
        }

    monkeypatch.setattr(
        web_app_module,
        "list_matured_label_monitoring_alerts",
        lambda *_args, **_kwargs: [{"id": 17, "status": "OPEN", "code": "BRIER_SCORE_DEGRADATION"}],
    )
    monkeypatch.setattr(
        web_app_module,
        "transition_matured_label_monitoring_alert",
        fake_transition,
    )

    anonymous = app.test_client()
    assert anonymous.get("/api/models/monitoring/alerts").status_code == 401

    platform_client = app.test_client()
    sign_in(
        platform_client,
        username="platform-alert-operator",
        password="platform-alert-operator-strong-password",
    )
    listed = platform_client.get("/api/models/monitoring/alerts?status=OPEN")
    assert listed.status_code == 200
    assert listed.get_json()["alerts"][0]["id"] == 17

    acknowledged = platform_client.post(
        "/api/models/monitoring/alerts/17/acknowledge",
        json={"rationale": "Reviewed the Brier degradation and assigned independent follow-up."},
    )
    assert acknowledged.status_code == 200
    assert acknowledged.get_json()["alert"]["status"] == "ACKNOWLEDGED"

    resolved = platform_client.post(
        "/api/models/monitoring/alerts/17/resolve",
        json={"rationale": "Confirmed the next matured cohort returned within the expected range."},
    )
    assert resolved.status_code == 200
    assert resolved.get_json()["alert"]["status"] == "RESOLVED"
    assert [item["action"] for item in captured] == ["ACKNOWLEDGED", "RESOLVED"]
    assert all(item["tenant_id"] > 0 for item in captured)
    assert all(len(item["rationale"]) >= 20 for item in captured)

    investigator = app.test_client()
    sign_in(investigator)
    forbidden = investigator.get("/api/models/monitoring/alerts")
    assert forbidden.status_code == 403



def test_monitoring_run_detail_is_platform_only_and_reports_digest_integrity(
    tmp_path: Path,
    monkeypatch,
):
    app = make_test_app(tmp_path)
    sessions = app.extensions["fraudlens_session_factory"]
    import fraudlens.web.app as web_app_module
    from fraudlens.security import create_local_user

    create_local_user(
        sessions,
        username="platform-report-reader",
        password="platform-report-reader-strong-password",
        role="platform_ml_engineer",
    )
    monkeypatch.setattr(
        web_app_module,
        "get_matured_label_monitoring_run",
        lambda *_args, **_kwargs: {
            "run_id": "monitoring-run-123",
            "tenant_id": 1,
            "report_sha256": "a" * 64,
            "calculated_sha256": "a" * 64,
            "integrity_valid": True,
            "report": {"status": "OK", "alerts": []},
        },
    )

    anonymous = app.test_client()
    assert anonymous.get("/api/models/monitoring/runs/monitoring-run-123").status_code == 401

    platform_client = app.test_client()
    sign_in(
        platform_client,
        username="platform-report-reader",
        password="platform-report-reader-strong-password",
    )
    response = platform_client.get("/api/models/monitoring/runs/monitoring-run-123")
    assert response.status_code == 200
    assert response.get_json()["integrity_valid"] is True
    assert response.get_json()["report"]["status"] == "OK"

    analyst = app.test_client()
    sign_in(analyst)
    forbidden = analyst.get("/api/models/monitoring/runs/monitoring-run-123")
    assert forbidden.status_code == 403


def test_model_monitoring_dashboard_is_platform_only_and_renders_controls(tmp_path: Path):
    from fraudlens.security import create_local_user

    app = make_test_app(tmp_path)
    sessions = app.extensions["fraudlens_session_factory"]
    create_local_user(
        sessions,
        username="platform-dashboard-user",
        password="platform-dashboard-password-123",
        role="platform_ml_engineer",
    )

    anonymous = app.test_client()
    assert anonymous.get("/model-monitoring").status_code == 302

    platform_client = app.test_client()
    sign_in(
        platform_client,
        username="platform-dashboard-user",
        password="platform-dashboard-password-123",
    )
    response = platform_client.get("/model-monitoring")
    assert response.status_code == 200
    page = response.get_data(as_text=True)
    assert "Drift incidents" in page
    assert "Monitoring reports" in page
    assert "Input feature drift" in page
    assert "Labelled model performance" in page
    assert 'id="monitoring-domain-summary"' in page
    assert "Acknowledge incident" in page
    assert "operator rationale" in page.lower()
    assert 'name="csrf-token"' in page

    investigator = app.test_client()
    sign_in(investigator)
    assert investigator.get("/model-monitoring").status_code == 403
