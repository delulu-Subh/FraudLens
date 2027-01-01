"""Optional API contract tests; installed with the project's web extra."""

from pathlib import Path

import numpy as np
import pytest

flask = pytest.importorskip("flask")
joblib = pytest.importorskip("joblib")

from fraudlens.config import Settings  # noqa: E402
from fraudlens.web.app import create_app  # noqa: E402


class AmountProbabilityModel:
    def predict_proba(self, X):
        score = np.clip(X["Amount"].to_numpy(dtype=float) / 100.0, 0.0, 1.0)
        return np.column_stack([1.0 - score, score])


def test_realtime_api_scores_event_and_opens_review_case(tmp_path: Path):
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
        secret_key="test-only",
    )
    app = create_app(settings)
    app.config.update(TESTING=True)
    client = app.test_client()

    response = client.post(
        "/api/transactions",
        json={"transaction_id": "api-test-001", "features": {"Amount": 90, "Time": 20}},
    )
    assert response.status_code == 201
    result = response.get_json()
    assert result["risk_tier"] == "HIGH"
    assert result["case_created"] is True

    summary = client.get("/api/realtime/summary").get_json()
    assert summary["total_transactions"] == 1
    assert summary["flagged_transactions"] == 1
    assert summary["open_cases"] == 1

    duplicate = client.post(
        "/api/transactions",
        json={"transaction_id": "api-test-001", "features": {"Amount": 10, "Time": 21}},
    )
    assert duplicate.status_code == 409

    health = client.get("/api/health").get_json()
    assert health["model_bundle_available"] is True


def test_realtime_api_rejects_missing_feature(tmp_path: Path):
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
        data_dir=tmp_path / "data", artifact_dir=tmp_path / "artifacts",
        report_dir=tmp_path / "reports", model_bundle=bundle_path,
        database_url=f"sqlite:///{tmp_path / 'fraudlens.sqlite'}", secret_key="test-only",
    )
    client = create_app(settings).test_client()
    response = client.post(
        "/api/transactions",
        json={"transaction_id": "api-test-002", "features": {"Amount": 90}},
    )
    assert response.status_code == 400
    assert response.get_json()["code"] == "INVALID_TRANSACTION"
