import numpy as np
import pandas as pd
import pytest

from fraudlens.data.split import rolling_origin_splits
from fraudlens.metrics import joint_time_entity_bootstrap_metric_intervals
from fraudlens.models import backtest as backtest_module


class TinyProbabilityModel:
    def fit(self, X, y):
        return self

    def predict_proba(self, X):
        signal = X["signal"].to_numpy(dtype=float)
        scores = np.clip(0.05 + 0.85 * signal, 0.0, 1.0)
        return np.column_stack([1.0 - scores, scores])


def make_temporal_frame():
    rng = np.random.default_rng(101)
    time = np.repeat(np.arange(120), 20)
    labels = rng.binomial(1, 0.12, size=len(time))
    signal = np.clip(labels + rng.normal(0.0, 0.45, size=len(time)), 0.0, 1.0)
    return pd.DataFrame(
        {
            "Time": time,
            "signal": signal,
            "amount": rng.lognormal(mean=3.0, sigma=0.7, size=len(time)),
            "Class": labels,
        }
    )


def test_rolling_origin_keeps_timestamp_groups_and_expands_training_window():
    frame = make_temporal_frame()
    folds = rolling_origin_splits(
        frame,
        ["signal", "amount", "Time"],
        "Class",
        n_splits=3,
        min_train_fraction=0.50,
    )
    assert len(folds) == 3
    previous_train_size = 0
    previous_test_max = -1
    for fold in folds:
        assert fold.X_train["Time"].max() < fold.X_valid["Time"].min()
        assert fold.X_valid["Time"].max() < fold.X_test["Time"].min()
        assert len(fold.X_train) > previous_train_size
        assert fold.X_test["Time"].min() > previous_test_max
        assert fold.y_train.nunique() == 2
        assert fold.y_valid.nunique() == 2
        assert fold.y_test.nunique() == 2
        previous_train_size = len(fold.X_train)
        previous_test_max = fold.X_test["Time"].max()


def test_rolling_origin_rejects_missing_time_and_invalid_fold_count():
    frame = make_temporal_frame()
    with pytest.raises(ValueError, match="requires a chronological column"):
        rolling_origin_splits(frame.drop(columns=["Time"]), ["signal"], "Class")
    with pytest.raises(ValueError, match="at least 2"):
        rolling_origin_splits(frame, ["signal", "Time"], "Class", n_splits=1)



def make_large_temporal_frame():
    rng = np.random.default_rng(202)
    time = np.repeat(np.arange(600), 20)
    labels = rng.binomial(1, 0.12, size=len(time))
    signal = np.clip(labels + rng.normal(0.0, 0.45, size=len(time)), 0.0, 1.0)
    return pd.DataFrame(
        {
            "Time": time,
            "signal": signal,
            "amount": rng.lognormal(mean=3.0, sigma=0.7, size=len(time)),
            "account_id": [f"acct-{value:03d}" for value in rng.integers(0, 80, size=len(time))],
            "Class": labels,
        }
    )


def test_rolling_origin_preserves_test_time_and_entity_metadata_without_feature_leakage():
    frame = make_temporal_frame()
    frame["account_id"] = [f"acct-{index % 20:02d}" for index in range(len(frame))]
    folds = rolling_origin_splits(
        frame,
        ["signal", "amount"],
        "Class",
        n_splits=3,
        min_train_fraction=0.50,
        entity_column="account_id",
    )
    for fold in folds:
        assert fold.time_test is not None
        assert fold.entity_test is not None
        assert len(fold.time_test) == len(fold.y_test)
        assert len(fold.entity_test) == len(fold.y_test)
        assert "account_id" not in fold.X_test.columns
        assert fold.time_test.is_monotonic_increasing


def test_joint_time_entity_bootstrap_is_deterministic_and_reports_both_axes():
    rng = np.random.default_rng(818)
    time_groups = np.repeat(np.arange(120), 12)
    labels = rng.binomial(1, 0.15, size=len(time_groups))
    entities = np.asarray(
        [f"acct-{value:03d}" for value in rng.integers(0, 30, size=len(time_groups))]
    )
    scores = np.clip(labels + rng.normal(0.0, 0.35, size=len(labels)), 0.0, 1.0)

    arguments = {
        "y_true": labels,
        "scores": scores,
        "threshold": 0.50,
        "time_groups": time_groups,
        "entity_groups": entities,
        "n_bootstrap": 60,
        "random_state": 73,
        "block_size": 5,
    }
    first = joint_time_entity_bootstrap_metric_intervals(**arguments)
    second = joint_time_entity_bootstrap_metric_intervals(**arguments)

    assert first == second
    assert first["status"] == "available"
    assert first["method"] == "crossed_moving_time_block_entity_cluster_product_weight_bootstrap"
    assert first["timestamp_group_count"] == 120
    assert first["entity_count"] == 30
    assert first["time_block_size"] == 5
    assert first["valid_replicates"] >= 48
    assert first["accounts_for_time_block_dependence"] is True
    assert first["accounts_for_entity_cluster_dependence"] is True
    assert first["train_test_entity_disjointness_checked"] is False
    assert "average_precision" in first["intervals"]
    assert "estimated_operating_cost_per_1000_rows" in first["intervals"]
    assert all(
        interval["lower"] <= interval["upper"]
        for interval in first["intervals"].values()
    )
    assert "acct-000" not in str(first)


def test_joint_time_entity_bootstrap_reports_insufficient_cluster_dimensions():
    rng = np.random.default_rng(919)
    labels = rng.binomial(1, 0.20, size=240)
    scores = np.clip(labels + rng.normal(0.0, 0.4, size=240), 0.0, 1.0)
    times = np.repeat(np.arange(12), 20)
    too_few_entities = np.asarray([f"acct-{index % 8}" for index in range(240)])
    enough_entities = np.asarray([f"acct-{index % 24}" for index in range(240)])

    insufficient_entities = joint_time_entity_bootstrap_metric_intervals(
        labels, scores, 0.5, times, too_few_entities, n_bootstrap=30
    )
    insufficient_times = joint_time_entity_bootstrap_metric_intervals(
        labels, scores, 0.5, np.repeat(np.arange(9), 27)[:240], enough_entities[:240], n_bootstrap=30
    )

    assert insufficient_entities["status"] == "insufficient_entities"
    assert insufficient_entities["minimum_entities"] == 10
    assert insufficient_times["status"] == "insufficient_timestamp_groups"
    assert insufficient_times["minimum_timestamp_groups"] == 10


def test_walk_forward_reports_separate_time_block_and_entity_uncertainty(monkeypatch):
    monkeypatch.setattr(
        backtest_module,
        "build_supervised_models",
        lambda y, random_state=42: {"logistic_regression": TinyProbabilityModel()},
    )
    report = backtest_module.run_walk_forward_backtest(
        make_large_temporal_frame(),
        target_column="Class",
        model_names=["logistic_regression"],
        n_splits=2,
        min_train_fraction=0.50,
        random_state=59,
        entity_column="account_id",
        bootstrap_replicates=40,
        time_block_size=5,
    )

    assert report["schema_version"] == 6
    assert report["configuration"]["entity_column"] == "account_id"
    assert report["configuration"]["bootstrap_replicates"] == 40
    assert report["configuration"]["time_block_size"] == 5
    assert "account_id" not in report["dataset_profile"]["feature_columns"]
    assert "acct-000" not in str(report)

    for fold in report["fold_results"]:
        uncertainty = fold["test_uncertainty"]
        time_intervals = uncertainty["time_block_bootstrap"]
        entity_intervals = uncertainty["entity_cluster_bootstrap"]
        assert time_intervals["status"] == "available"
        assert time_intervals["resampling_unit"] == "contiguous_timestamp_group_blocks"
        assert time_intervals["time_block_size"] == 5
        assert time_intervals["valid_replicates"] >= 32
        assert "average_precision" in time_intervals["intervals"]
        assert entity_intervals["status"] == "available"
        assert entity_intervals["entity_count"] >= 10
        assert entity_intervals["accounts_for_time_block_dependence"] is False
        assert "average_precision" in entity_intervals["intervals"]
        joint_intervals = uncertainty["joint_time_entity_bootstrap"]
        assert joint_intervals["status"] == "available"
        assert joint_intervals["resampling_unit"] == "time_block_x_entity_cluster_product_weights"
        assert joint_intervals["accounts_for_time_block_dependence"] is True
        assert joint_intervals["accounts_for_entity_cluster_dependence"] is True
        assert joint_intervals["train_test_entity_disjointness_checked"] is False
        assert joint_intervals["valid_replicates"] >= 32
        assert "average_precision" in joint_intervals["intervals"]


def make_entity_local_temporal_frame():
    frame = make_large_temporal_frame()
    frame["account_id"] = [f"acct-{value:03d}" for value in frame["Time"]]
    crossing_pairs = [
        (299, 300, "cross-train-calibration"),
        (349, 350, "cross-calibration-validation"),
        (399, 400, "cross-validation-test"),
    ]
    for left_group, right_group, entity_id in crossing_pairs:
        frame.loc[frame["Time"].isin([left_group, right_group]), "account_id"] = entity_id
    # This entity recurs after fold 1's test cutoff. That future observation must
    # not cause its earlier in-window training row to be purged from fold 1.
    frame.loc[frame["Time"].isin([50, 599]), "account_id"] = "future-window-recurrence"
    return frame


def test_rolling_origin_entity_disjoint_mode_purges_cross_partition_entities():
    frame = make_entity_local_temporal_frame()
    folds = rolling_origin_splits(
        frame,
        ["signal", "amount"],
        "Class",
        n_splits=2,
        min_train_fraction=0.50,
        entity_column="account_id",
        entity_disjoint=True,
    )

    assert len(folds) == 2
    for fold_index, fold in enumerate(folds):
        metadata = fold.split_metadata
        assert metadata["mode"] == "purged_walk_forward_entity_disjoint"
        assert metadata["entity_disjoint"] is True
        assert metadata["fold"] == fold_index + 1
        assert all(value == 0 for value in metadata["partition_entity_overlaps"].values())
        assert "cross-train-calibration" not in str(metadata)
        assert "cross-calibration-validation" not in str(metadata)
        assert "cross-validation-test" not in str(metadata)
        assert fold.entity_test is not None
        assert len(fold.entity_test) == len(fold.y_test)
        assert fold.y_train.nunique() == 2
        assert fold.y_calibration.nunique() == 2
        assert fold.y_valid.nunique() == 2
        assert fold.y_test.nunique() == 2
        assert "account_id" not in fold.X_train.columns

    assert folds[0].split_metadata["purged_entities"] == 3
    assert folds[0].split_metadata["purged_rows"] == 120
    fold_one_train_entities = set(
        frame.loc[folds[0].X_train.index, "account_id"].astype(str)
    )
    assert "future-window-recurrence" in fold_one_train_entities
    assert folds[1].split_metadata["purged_entities"] == 1


def test_rolling_origin_entity_disjoint_mode_requires_entity_column():
    frame = make_large_temporal_frame()
    with pytest.raises(ValueError, match="requires entity_column"):
        rolling_origin_splits(
            frame,
            ["signal", "amount"],
            "Class",
            n_splits=2,
            entity_disjoint=True,
        )


def test_walk_forward_entity_disjoint_mode_persists_fold_purge_diagnostics(monkeypatch):
    monkeypatch.setattr(
        backtest_module,
        "build_supervised_models",
        lambda y, random_state=42: {"logistic_regression": TinyProbabilityModel()},
    )
    report = backtest_module.run_walk_forward_backtest(
        make_entity_local_temporal_frame(),
        target_column="Class",
        model_names=["logistic_regression"],
        n_splits=2,
        min_train_fraction=0.50,
        random_state=83,
        entity_column="account_id",
        entity_disjoint=True,
        bootstrap_replicates=0,
    )

    assert report["schema_version"] == 6
    assert report["configuration"]["entity_disjoint"] is True
    assert "account_id" not in report["dataset_profile"]["feature_columns"]
    assert "cross-train-calibration" not in str(report)
    for fold in report["fold_results"]:
        metadata = fold["split_metadata"]
        assert metadata["entity_disjoint"] is True
        assert all(value == 0 for value in metadata["partition_entity_overlaps"].values())
        assert fold["test_uncertainty"]["joint_time_entity_bootstrap"][
            "train_test_entity_disjointness_checked"
        ] is True
        assert fold["test_uncertainty"]["joint_time_entity_bootstrap"]["status"] == "disabled"


def test_walk_forward_entity_disjoint_mode_requires_entity_column():
    with pytest.raises(ValueError, match="entity_disjoint requires entity_column"):
        backtest_module.run_walk_forward_backtest(
            make_large_temporal_frame(),
            target_column="Class",
            model_names=["logistic_regression"],
            n_splits=2,
            entity_disjoint=True,
            bootstrap_replicates=0,
        )


def test_walk_forward_uncertainty_can_be_disabled(monkeypatch):
    monkeypatch.setattr(
        backtest_module,
        "build_supervised_models",
        lambda y, random_state=42: {"logistic_regression": TinyProbabilityModel()},
    )
    frame = make_temporal_frame()
    frame["account_id"] = [f"acct-{index % 20:02d}" for index in range(len(frame))]
    report = backtest_module.run_walk_forward_backtest(
        frame,
        target_column="Class",
        model_names=["logistic_regression"],
        n_splits=3,
        min_train_fraction=0.50,
        entity_column="account_id",
        bootstrap_replicates=0,
    )
    for fold in report["fold_results"]:
        assert fold["test_uncertainty"]["time_block_bootstrap"]["status"] == "disabled"
        assert fold["test_uncertainty"]["entity_cluster_bootstrap"]["status"] == "disabled"
        assert fold["test_uncertainty"]["joint_time_entity_bootstrap"]["status"] == "disabled"


def test_walk_forward_backtest_reports_fold_metrics_and_validation_stability(monkeypatch):
    monkeypatch.setattr(
        backtest_module,
        "build_supervised_models",
        lambda y, random_state=42: {"logistic_regression": TinyProbabilityModel()},
    )
    frame = make_temporal_frame()
    report = backtest_module.run_walk_forward_backtest(
        frame,
        target_column="Class",
        model_names=["logistic_regression"],
        n_splits=3,
        min_train_fraction=0.50,
        random_state=29,
    )

    assert report["schema_version"] == 6
    assert report["configuration"]["method"] == "expanding_window_walk_forward"
    assert report["configuration"]["probability_calibration"] == "platt_sigmoid_on_separate_calibration_block"
    assert report["configuration"]["random_state"] == 29
    assert len(report["fold_results"]) == 3
    assert len(report["model_summary"]) == 1
    assert len(report["validation_leaderboard"]) == 1

    summary = report["model_summary"][0]
    assert summary["model"] == "logistic_regression"
    assert summary["folds"] == 3
    assert summary["average_precision_mean"] > 0
    assert summary["average_precision_std"] >= 0
    assert summary["validation_rank_mean"] == 1.0
    assert summary["validation_top_rank_count"] == 3
    assert summary["validation_top_rank_rate"] == 1.0
    assert summary["validation_estimated_cost_mean"] >= 0
    assert report["validation_leaderboard"][0]["overall_validation_rank"] == 1
    assert report["validation_leaderboard"][0]["model"] == "logistic_regression"
    assert summary["test_rows_total"] == sum(
        row["test_rows"] for row in report["fold_results"]
    )
    for fold in report["fold_results"]:
        assert fold["threshold_selected_on_validation"] == fold["threshold"]
        assert fold["calibration_period"]["time_max"] < fold["validation_period"]["time_min"]
        assert fold["test_period"]["time_min"] > fold["validation_period"]["time_max"]
        assert fold["calibration_class_counts"]["1"] > 0
        assert 0.0 <= fold["brier_score"] <= 1.0
        assert fold["validation_rank"] == 1
        assert fold["validation_average_precision"] > 0


def test_validation_ranks_are_fold_local_and_tie_break_deterministically(monkeypatch):
    monkeypatch.setattr(
        backtest_module,
        "build_supervised_models",
        lambda y, random_state=42: {
            "random_forest": TinyProbabilityModel(),
            "logistic_regression": TinyProbabilityModel(),
        },
    )
    report = backtest_module.run_walk_forward_backtest(
        make_temporal_frame(),
        target_column="Class",
        model_names=["random_forest", "logistic_regression"],
        n_splits=3,
        min_train_fraction=0.50,
        random_state=31,
    )

    assert len(report["fold_results"]) == 6
    for fold_number in (1, 2, 3):
        rows = [row for row in report["fold_results"] if row["fold"] == fold_number]
        ranks = {row["model"]: row["validation_rank"] for row in rows}
        assert ranks == {"logistic_regression": 1, "random_forest": 2}

    leaderboard = report["validation_leaderboard"]
    assert [row["model"] for row in leaderboard] == [
        "logistic_regression",
        "random_forest",
    ]
    assert leaderboard[0]["mean_validation_rank"] == 1.0
    assert leaderboard[1]["mean_validation_rank"] == 2.0



def test_cost_sensitivity_is_validation_only_and_reports_test_metrics(monkeypatch):
    monkeypatch.setattr(
        backtest_module,
        "build_supervised_models",
        lambda y, random_state=42: {"logistic_regression": TinyProbabilityModel()},
    )
    ratios = [1.0, 50.0, 500.0]
    report = backtest_module.run_walk_forward_backtest(
        make_temporal_frame(),
        target_column="Class",
        model_names=["logistic_regression"],
        n_splits=3,
        min_train_fraction=0.50,
        random_state=47,
        cost_sensitivity_ratios=ratios,
    )

    sensitivity = report["cost_sensitivity"]
    assert sensitivity["method"] == "validation_threshold_sensitivity_normalized_false_positive_cost"
    assert [item["false_negative_to_false_positive_ratio"] for item in sensitivity["scenarios"]] == ratios
    assert report["configuration"]["cost_sensitivity_ratios"] == ratios

    selected_thresholds = []
    for scenario in sensitivity["scenarios"]:
        assert scenario["false_positive_cost"] == 1.0
        assert scenario["false_negative_cost"] == scenario["false_negative_to_false_positive_ratio"]
        assert len(scenario["fold_results"]) == 3
        assert len(scenario["validation_leaderboard"]) == 1
        assert scenario["validation_leaderboard"][0]["overall_validation_rank"] == 1
        assert "test_average_precision" not in scenario["validation_leaderboard"][0]
        for row in scenario["fold_results"]:
            assert row["validation_rank"] == 1
            assert row["validation_estimated_cost"] >= 0
            assert row["test_estimated_operating_cost"] >= 0
            assert 0.0 <= row["test_alert_rate"] <= 1.0
        selected_thresholds.append(
            [row["threshold_selected_on_validation"] for row in scenario["fold_results"]]
        )

    # Higher relative false-negative cost cannot make the selected validation
    # threshold stricter under the same scores and review-capacity constraint.
    for fold_index in range(3):
        assert selected_thresholds[2][fold_index] <= selected_thresholds[1][fold_index]
        assert selected_thresholds[1][fold_index] <= selected_thresholds[0][fold_index]

    stability = sensitivity["cross_scenario_model_stability"]
    assert len(stability) == 1
    assert stability[0]["model"] == "logistic_regression"
    assert stability[0]["scenario_fold_observations"] == 9


def test_cost_sensitivity_rejects_non_positive_or_duplicate_ratios(monkeypatch):
    monkeypatch.setattr(
        backtest_module,
        "build_supervised_models",
        lambda y, random_state=42: {"logistic_regression": TinyProbabilityModel()},
    )
    for ratios in ([0.0, 10.0], [-1.0], [10.0, 10.0], []):
        with pytest.raises(ValueError, match="cost_sensitivity_ratios"):
            backtest_module.run_walk_forward_backtest(
                make_temporal_frame(),
                target_column="Class",
                model_names=["logistic_regression"],
                cost_sensitivity_ratios=ratios,
            )


def test_backtest_rejects_unavailable_model(monkeypatch):
    monkeypatch.setattr(
        backtest_module,
        "build_supervised_models",
        lambda y, random_state=42: {"logistic_regression": TinyProbabilityModel()},
    )
    with pytest.raises(ValueError, match="Unsupported supervised model names"):
        backtest_module.run_walk_forward_backtest(
            make_temporal_frame(),
            target_column="Class",
            model_names=["made_up_model"],
        )
