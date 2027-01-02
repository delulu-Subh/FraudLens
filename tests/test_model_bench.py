from __future__ import annotations

import json

from fraudlens.demo_data import generate_demo_transactions
from fraudlens.models.train import train_and_evaluate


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

    persisted_report = json.loads(
        bundle_path.with_name("training_report.json").read_text(encoding="utf-8")
    )
    assert persisted_report["champion"] == report["champion"]
    assert persisted_report["validation_leaderboard"] == leaderboard
