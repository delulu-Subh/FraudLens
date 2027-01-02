from __future__ import annotations

import json

import joblib

from fraudlens.demo_data import generate_demo_transactions
from fraudlens.models.train import train_and_evaluate
from fraudlens.robustness import run_robustness_audit


def test_end_to_end_benchmark_trains_core_models_and_ranks_only_on_validation(tmp_path):
    frame = generate_demo_transactions(rows=1_500, fraud_rate=0.10, random_state=41)
    bundle_path = tmp_path / "model-bench" / "bundle.joblib"

    report = train_and_evaluate(
        frame,
        bundle_path,
        target_column="Class",
        include_autoencoder=False,
        random_state=41,
        bootstrap_replicates=0,
    )

    core_candidates = {
        "logistic_regression",
        "sgd_logistic",
        "linear_svc",
        "gaussian_nb",
        "random_forest",
        "extra_trees",
        "hist_gradient_boosting",
    }
    trained_names = {item["model"] for item in report["models"]}
    assert core_candidates.issubset(trained_names)
    assert "isolation_forest" in trained_names

    leaderboard = report["validation_leaderboard"]
    assert {item["model"] for item in leaderboard} == trained_names
    assert [item["validation_rank"] for item in leaderboard] == list(
        range(1, len(leaderboard) + 1)
    )
    assert report["champion"] == leaderboard[0]["model"]
    assert leaderboard == sorted(
        leaderboard,
        key=lambda item: (
            item["validation_estimated_operating_cost"],
            -item["validation_average_precision"],
            item["validation_alerts"],
            item["model"],
        ),
    )
    assert all(
        "validation_average_precision" in item
        and "validation_estimated_operating_cost" in item
        for item in leaderboard
    )
    assert all("test_average_precision" not in item for item in leaderboard)

from __future__ import annotations

import json

import joblib

from fraudlens.demo_data import generate_demo_transactions
from fraudlens.models.train import train_and_evaluate
from fraudlens.robustness import run_robustness_audit


def test_end_to_end_benchmark_trains_core_models_and_ranks_only_on_validation(tmp_path):
    frame = generate_demo_transactions(rows=1_500, fraud_rate=0.10, random_state=41)
    bundle_path = tmp_path / "model-bench" / "bundle.joblib"

    report = train_and_evaluate(
        frame,
        bundle_path,
        target_column="Class",
        include_autoencoder=False,
        random_state=41,
        bootstrap_replicates=0,
    )

    core_candidates = {
        "logistic_regression",
        "sgd_logistic",
        "linear_svc",
        "gaussian_nb",
        "random_forest",
        "extra_trees",
        "hist_gradient_boosting",
    }
    trained_names = {item["model"] for item in report["models"]}
    assert core_candidates.issubset(trained_names)
    assert "isolation_forest" in trained_names

    leaderboard = report["validation_leaderboard"]
    assert {item["model"] for item in leaderboard} == trained_names
    assert [item["validation_rank"] for item in leaderboard] == list(
        range(1, len(leaderboard) + 1)
    )
    assert report["champion"] == leaderboard[0]["model"]
    assert leaderboard == sorted(
        leaderboard,
        key=lambda item: (
            item["validation_estimated_operating_cost"],
            -item["validation_average_precision"],
            item["validation_alerts"],
            item["model"],
        ),
    )
    assert all(
        "validation_average_precision" in item
        and "validation_estimated_operating_cost" in item
        for item in leaderboard
    )
    assert all("test_average_precision" not in item for item in leaderboard)

    dataset_digest = report["training_manifest"]["canonical_dataset_sha256"]

    persisted_report = json.loads(
        bundle_path.with_name("training_report.json").read_text(encoding="utf-8")
    )
    assert persisted_report["champion"] == report["champion"]
    assert persisted_report["validation_leaderboard"] == leaderboard

    # Run the frozen, real champion on a separately generated synthetic holdout.
    evaluation_frame = generate_demo_transactions(
        rows=900,
        fraud_rate=0.10,
        random_state=409,
    )
    bundle = joblib.load(bundle_path)
    robustness_report = run_robustness_audit(
        evaluation_frame,
        bundle,
        random_state=73,
        max_feature_ablations=5,
    )
    assert robustness_report["model"] == report["champion"]
    assert robustness_report["evaluation_dataset"]["rows"] == len(evaluation_frame)
    assert robustness_report["evaluation_dataset"]["sha256"] != dataset_digest
    assert len(robustness_report["scenarios"]) == 4
    assert robustness_report["protocol"]["model_refitted"] is False
    assert robustness_report["protocol"]["threshold_reselected"] is False
