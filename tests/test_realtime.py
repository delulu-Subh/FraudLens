import numpy as np
import pandas as pd
import pytest

from fraudlens.realtime import (
    TransactionValidationError,
    score_transaction,
    validate_transaction_envelope,
)
from fraudlens.simulator import (
    build_simulated_transaction,
    iter_simulated_transactions,
    post_transaction,
)


class AmountProbabilityModel:
    def predict_proba(self, X):
        score = np.clip(X["Amount"].to_numpy(dtype=float) / 100.0, 0.0, 1.0)
        return np.column_stack([1.0 - score, score])


def make_bundle():
    background = pd.DataFrame({"Amount": [5.0, 10.0, 20.0, 30.0], "Time": [1.0, 2.0, 3.0, 4.0]})
    return {
        "format_version": 1,
        "champion": "baseline",
        "models": {"baseline": AmountProbabilityModel()},
        "feature_columns": ["Amount", "Time"],
        "target_column": "Class",
        "thresholds": {"baseline": 0.5},
        "validation_scores": {"baseline": np.array([0.05, 0.1, 0.2, 0.3, 0.6, 0.8])},
        "validation_quantiles": {"baseline": [0.2, 0.5, 0.8]},
        "background_features": background,
    }


def test_validate_transaction_envelope_enforces_event_time_and_schema_contract():
    body = {
        "transaction_id": "txn-001",
        "event_time": "2027-01-01T10:00:00+00:00",
        "schema_version": "legacy-pca-v1",
        "features": {"Amount": 15.5, "Time": 10},
        "scenario": "normal",
    }
    ref, event_time, version, facts, scenario = validate_transaction_envelope(body)
    assert ref == "txn-001"
    assert event_time == "2027-01-01T10:00:00+00:00"
    assert version == "legacy-pca-v1"
    assert facts == {"_development_features": {"Amount": 15.5, "Time": 10}}
    assert scenario == "normal"


@pytest.mark.parametrize("body", [
    None,
    {"transaction_id": "bad id", "event_time": "2027-01-01T10:00:00Z", "schema_version": "v1"},
    {"transaction_id": "missing-time", "schema_version": "v1"},
    {"transaction_id": "naive-time", "event_time": "2027-01-01T10:00:00", "schema_version": "v1"},
    {
        "transaction_id": "bad-schema",
        "event_time": "2027-01-01T10:00:00Z",
        "schema_version": "not valid",
    },
])
def test_validate_transaction_envelope_rejects_invalid_event(body):
    with pytest.raises(TransactionValidationError):
        validate_transaction_envelope(body)


def test_score_transaction_returns_model_decision_fields():
    result = score_transaction({"Amount": 90.0, "Time": 5.0}, make_bundle())
    assert result["model_name"] == "baseline"
    assert result["risk_tier"] == "HIGH"
    assert result["model_score"] == pytest.approx(0.9)
    assert result["payload"]["Amount"] == 90.0


def test_simulator_emits_only_model_features_and_demo_metadata():
    bundle = make_bundle()
    rng = np.random.default_rng(7)
    event = build_simulated_transaction(bundle, anomaly=True, rng=rng, sequence=1)
    assert set(event["features"]) == {"Amount", "Time"}
    assert event["event_time"]
    assert event["schema_version"] == "legacy-pca-v1"
    assert "source" not in event
    assert event["scenario"] == "synthetic_anomaly_injected"
    assert "Class" not in event["features"]


def test_simulator_iterator_is_reproducible():
    bundle = make_bundle()
    first = list(iter_simulated_transactions(bundle, count=4, anomaly_rate=0.5, seed=9))
    second = list(iter_simulated_transactions(bundle, count=4, anomaly_rate=0.5, seed=9))
    assert [row["scenario"] for row in first] == [row["scenario"] for row in second]
    assert [list(row["features"].values()) for row in first] == [list(row["features"].values()) for row in second]


def test_simulator_rejects_non_http_api_urls():
    with pytest.raises(ValueError, match="HTTP"):
        post_transaction("file:///etc/passwd", {}, producer_token="test-token")
