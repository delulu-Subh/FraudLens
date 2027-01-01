"""Security and API contract tests for the optional web extra."""

from pathlib import Path

import numpy as np
import pytest

joblib = pytest.importorskip("joblib")

from fraudlens.config import Settings


class AmountProbabilityModel:
    def predict_proba(self, X):
        score = np.clip(X["Amount"].to_numpy(dtype=float) / 100.0, 0.0, 1.0)
        return np.column_stack([1.0 - score, score])


def make_test_app(tmp_path: Path):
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
        api_token="test-api-token-0123456789-abcdef",
        environment="testing",
    )
    app = create_app(settings)
    app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    create_local_user(
        app.extensions["fraudlens_session_factory"],
        username="test-analyst",
        password="test-passphrase-strong-123",
        role="fraud_analyst",
    )
    return app


def sign_in(client):
    response = client.post(
        "/login",
        data={"username": "test-analyst", "password": "test-passphrase-strong-123"},
        follow_redirects=False,
    )
    assert response.status_code == 302


def test_realtime_api_requires_bearer_and_returns_minimal_decision(tmp_path: Path):
    app = make_test_app(tmp_path)
    client = app.test_client()
    payload = {"transaction_id": "api-test-001", "features": {"Amount": 90, "Time": 20}}

    anonymous = client.post("/api/transactions", json=payload)
    assert anonymous.status_code == 401
    assert anonymous.get_json()["code"] == "UNAUTHORIZED"

    response = client.post(
        "/api/transactions",
        json=payload,
        headers={"Authorization": "Bearer test-api-token-0123456789-abcdef"},
    )
    assert response.status_code == 201
    result = response.get_json()
    assert result["risk_tier"] == "HIGH"
    assert result["case_created"] is True
    assert "model_score" not in result
    assert "risk_percentile" not in result
    assert "decision_threshold" not in result

    sign_in(client)
    summary = client.get("/api/realtime/summary").get_json()
    assert summary["total_transactions"] == 1
    assert summary["flagged_transactions"] == 1
    assert summary["open_cases"] == 1

    duplicate = client.post(
        "/api/transactions",
        json={"transaction_id": "api-test-001", "features": {"Amount": 10, "Time": 21}},
        headers={"Authorization": "Bearer test-api-token-0123456789-abcdef"},
    )
    assert duplicate.status_code == 409

    health = client.get("/api/health").get_json()
    assert health == {"status": "ok"}


def test_realtime_api_rejects_missing_feature_without_detail_leak(tmp_path: Path):
    app = make_test_app(tmp_path)
    client = app.test_client()
    response = client.post(
        "/api/transactions",
        json={"transaction_id": "api-test-002", "features": {"Amount": 90}},
        headers={"Authorization": "Bearer test-api-token-0123456789-abcdef"},
    )
    assert response.status_code == 400
    assert response.get_json()["code"] == "INVALID_TRANSACTION"
    assert "Time" not in response.get_json()["error"]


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
    response = client.post(
        "/login",
        data={"username": "test-auditor", "password": "auditor-passphrase-strong-456"},
    )
    assert response.status_code == 302
    denied = client.post(
        "/cases/1/review",
        data={"status": "CONFIRMED_FRAUD", "notes": "not allowed"},
    )
    assert denied.status_code == 403


def test_api_enforces_body_limit_even_with_chunked_style_missing_length(tmp_path: Path):
    app = make_test_app(tmp_path)
    client = app.test_client()
    payload = {"padding": "x" * (1024 * 1024 + 10)}
    response = client.post(
        "/api/transactions",
        data=__import__("json").dumps(payload),
        content_type="application/json",
        headers={"Authorization": "Bearer test-api-token-0123456789-abcdef"},
    )
    assert response.status_code == 413
    assert response.get_json()["code"] == "PAYLOAD_TOO_LARGE"


def test_api_rejects_non_json_content_type(tmp_path: Path):
    app = make_test_app(tmp_path)
    client = app.test_client()
    response = client.post(
        "/api/transactions",
        data='{"transaction_id":"not-json-content-type"}',
        headers={"Authorization": "Bearer test-api-token-0123456789-abcdef"},
    )
    assert response.status_code == 415
