import hashlib
import json

import numpy as np
import pandas as pd

from fraudlens.demo_data import generate_demo_transactions
from fraudlens.models import train as train_module


class TinyProbabilityModel:
    def fit(self, X, y):
        return self

    def predict_proba(self, X):
        positive = 1.0 / (1.0 + np.exp(-X["V9"].to_numpy(dtype=float)))
        return np.column_stack([1.0 - positive, positive])


class TinyAnomalyModel:
    def fit(self, X):
        return self

    def decision_function(self, X):
        return -X["V9"].to_numpy(dtype=float)


def test_training_writes_manifest_and_test_intervals(tmp_path, monkeypatch):
    monkeypatch.setattr(
        train_module,
        "build_supervised_models",
        lambda y, random_state=42: {"tiny_supervised": TinyProbabilityModel()},
    )
    monkeypatch.setattr(
        train_module,
        "build_isolation_forest",
        lambda contamination=0.002, random_state=42: TinyAnomalyModel(),
    )

    frame = generate_demo_transactions(rows=1_500, fraud_rate=0.05)
    frame["entity_id"] = np.repeat(np.arange(750), 2)
    source = tmp_path / "transactions.csv"
    frame.to_csv(source, index=False)
    bundle_path = tmp_path / "artifacts" / "model_bundle.joblib"

    report = train_module.train_and_evaluate(
        frame,
        bundle_path,
        target_column="Class",
        include_autoencoder=False,
        random_state=19,
        bootstrap_replicates=12,
        source_path=source,
        entity_column="entity_id",
    )

    manifest_path = bundle_path.with_name("training_manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    training_report = json.loads(
        bundle_path.with_name("training_report.json").read_text(encoding="utf-8")
    )

    assert manifest["training_run_id"] == report["training_run_id"]
    assert manifest["source_file_sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
    assert manifest["random_state"] == 19
    assert manifest["class_counts"]["test"]["0"] > 0
    assert manifest["class_counts"]["test"]["1"] > 0
    assert manifest["class_counts"]["calibration"]["0"] > 0
    assert manifest["class_counts"]["calibration"]["1"] > 0
    assert manifest["calibration"]["method"] == "platt_sigmoid"
    assert manifest["bootstrap"]["method"] == "stratified_entity_cluster_percentile_bootstrap"
    assert manifest["bootstrap"]["resampling_unit"] == "entity_cluster"
    assert manifest["bootstrap"]["entity_column"] == "entity_id"
    assert manifest["bootstrap"]["test_entity_count"] >= 10
    assert "entity_id" not in manifest["feature_columns"]
    assert manifest["split_boundaries"]["calibration"]["rows"] > 0
    assert set(manifest["model_parameters"]) == {"tiny_supervised", "isolation_forest"}
    assert len(training_report["models"][0]["confidence_intervals"]) == 6
    assert "precision_at_100" in training_report["models"][0]
    assert 0.0 <= training_report["models"][0]["calibration"]["brier_score"] <= 1.0
    assert "expected_calibration_error" in training_report["models"][0]["calibration"]
    leaderboard = training_report["validation_leaderboard"]
    assert leaderboard[0]["model"] == report["champion"]
    assert leaderboard[0]["validation_rank"] == 1
    assert all("validation_estimated_operating_cost" in item for item in leaderboard)
    assert "test_average_precision" not in leaderboard[0]
    assert "candidate_models" in manifest

    assert "The split did not enforce entity-disjoint partitions." in training_report["note"]



def test_training_manifest_records_purged_entity_disjoint_split(tmp_path, monkeypatch):
    monkeypatch.setattr(
        train_module,
        "build_supervised_models",
        lambda y, random_state=42: {"tiny_supervised": TinyProbabilityModel()},
    )
    monkeypatch.setattr(
        train_module,
        "build_isolation_forest",
        lambda contamination=0.002, random_state=42: TinyAnomalyModel(),
    )

    entity_count = 1_000
    labels = np.tile([0, 1], entity_count)
    rng = np.random.default_rng(123)
    frame = pd.DataFrame(
        {
            "Time": np.repeat(np.arange(entity_count), 2),
            "entity_id": np.repeat(np.arange(entity_count), 2),
            "Amount": rng.lognormal(mean=3.0, sigma=0.5, size=entity_count * 2),
            "V9": labels * 3.0 + rng.normal(0.0, 0.2, size=entity_count * 2),
            "Class": labels,
        }
    )
    bundle_path = tmp_path / "artifacts" / "entity_disjoint_bundle.joblib"

    report = train_module.train_and_evaluate(
        frame,
        bundle_path,
        target_column="Class",
        include_autoencoder=False,
        random_state=23,
        bootstrap_replicates=12,
        entity_column="entity_id",
        entity_disjoint=True,
    )

    assert (
        "entity-disjoint after cross-boundary entities were purged" in report["note"]
    )
    assert "did not enforce entity-disjoint" not in report["note"]

    manifest = json.loads(
        bundle_path.with_name("training_manifest.json").read_text(encoding="utf-8")
    )
    split = manifest["entity_disjoint_split"]
    assert split["enabled"] is True
    assert split["entity_column"] == "entity_id"
    assert split["metadata"]["mode"] == "purged_chronological_entity_disjoint"
    assert split["metadata"]["purged_entities"] == 0
    assert split["metadata"]["purged_rows"] == 0
    assert split["metadata"]["partition_entities"] == {
        "train": 500,
        "calibration": 100,
        "validation": 200,
        "test": 200,
    }
    assert manifest["bootstrap"]["resampling_unit"] == "entity_cluster"
    assert not any(
        "does not enforce entity-disjoint" in limitation
        for limitation in manifest["limitations"]
    )
