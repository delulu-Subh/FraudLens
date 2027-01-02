from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from fraudlens.robustness import run_robustness_audit


class SimpleProbabilityModel:
    def predict_proba(self, X):
        values = (
            0.8 * X["amount"].to_numpy(dtype=float)
            + 0.45 * X["velocity"].to_numpy(dtype=float)
        )
        probability = 1.0 / (1.0 + np.exp(-values))
        return np.column_stack([1.0 - probability, probability])


def make_bundle():
    rng = np.random.default_rng(1001)
    reference = pd.DataFrame(
        {
            "amount": rng.normal(0.0, 1.0, size=160),
            "velocity": rng.normal(0.0, 1.0, size=160),
            "balance_delta": rng.normal(0.0, 0.7, size=160),
        }
    )
    return {
        "format_version": 1,
        "champion": "simple",
        "models": {"simple": SimpleProbabilityModel()},
        "feature_columns": ["amount", "velocity", "balance_delta"],
        "target_column": "Class",
        "thresholds": {"simple": 0.55},
        "validation_scores": {"simple": np.linspace(0.01, 0.99, 160)},
        "validation_quantiles": {"simple": [0.0, 0.65, 1.0]},
        "calibrators": {},
        "background_features": reference,
        "cost_assumptions": {
            "false_positive_cost": 5.0,
            "false_negative_cost": 500.0,
        },
        "dataset_sha256": "training-dataset-placeholder",
    }


def make_evaluation_frame(rows=600):
    rng = np.random.default_rng(1002)
    frame = pd.DataFrame(
        {
            "amount": rng.normal(0.0, 1.0, size=rows),
            "velocity": rng.normal(0.0, 1.0, size=rows),
            "balance_delta": rng.normal(0.0, 0.7, size=rows),
        }
    )
    logits = (
        0.8 * frame["amount"]
        + 0.45 * frame["velocity"]
        + rng.normal(0.0, 0.8, size=rows)
    )
    labels = (logits > np.quantile(logits, 0.78)).astype(int)
    frame["Class"] = labels
    return frame


def test_robustness_audit_reports_fixed_threshold_synthetic_scenarios():
    frame = make_evaluation_frame()
    bundle = make_bundle()

    report = run_robustness_audit(frame, bundle, random_state=73)

    assert report["report_schema_version"] == 1
    assert report["status"] == "RESEARCH_DIAGNOSTIC_ONLY"
    assert report["model"] == "simple"
    assert report["model_score_kind"] == "uncalibrated_model_score"
    assert report["feature_ablation_selection_policy"] == "descending_training_reference_iqr"
    assert report["threshold_source"] == "fixed_training_bundle_threshold"
    assert report["evaluation_dataset"]["rows"] == len(frame)
    assert report["evaluation_dataset"]["fraud_count"] == int(frame["Class"].sum())
    assert report["protocol"]["model_refitted"] is False
    assert report["protocol"]["calibrator_refitted"] is False
    assert report["protocol"]["threshold_reselected"] is False
    assert len(report["scenarios"]) == 4
    assert [item["name"] for item in report["scenarios"]] == [
        "independent_iqr_noise_0.01",
        "independent_iqr_noise_0.05",
        "training_reference_tail_clipping",
        "independent_feature_permutation",
    ]
    for scenario in report["scenarios"]:
        assert scenario["threshold_reselected"] is False
        assert scenario["model_refitted"] is False
        assert "average_precision" in scenario["metrics"]
        assert "recall" in scenario["metric_deltas_vs_baseline"]
        assert 0.0 <= scenario["score_drift"]["decision_flip_rate"] <= 1.0
        assert 0.0 <= scenario["score_drift"]["fraud_alerts_lost_rate"] <= 1.0
        assert scenario["score_drift"]["spearman_rank_correlation"] is None or (
            -1.0 <= scenario["score_drift"]["spearman_rank_correlation"] <= 1.0
        )
    assert len(report["single_feature_median_ablations"]) == 3
    evasion = report["bounded_evasion_stress"]
    assert evasion["status"] == "available"
    assert evasion["method"] == "bounded_score_query_coordinate_search"
    assert evasion["rows_evaluated"] <= 1_000
    assert evasion["threshold_reselected"] is False
    assert evasion["model_refitted"] is False
    assert evasion["calibrator_refitted"] is False
    assert evasion["maximum_observed_feature_delta_iqr"] <= 0.05 + 1e-9
    assert 0.0 <= evasion["evasion_rate"] <= 1.0
    assert all(name in frame.columns for name in evasion["features_considered"])
    assert report["evaluation_dataset"]["overlap_with_training_data_verified"] is False


def test_bounded_evasion_stress_is_reproducible_and_budgeted():
    frame = make_evaluation_frame(rows=450)
    bundle = make_bundle()
    first = run_robustness_audit(
        frame,
        bundle,
        random_state=121,
        evasion_budget_iqr=0.10,
        max_evasion_rows=80,
        max_evasion_features=2,
        evasion_passes=2,
    )
    second = run_robustness_audit(
        frame,
        bundle,
        random_state=121,
        evasion_budget_iqr=0.10,
        max_evasion_rows=80,
        max_evasion_features=2,
        evasion_passes=2,
    )

    evasion = first["bounded_evasion_stress"]
    assert evasion == second["bounded_evasion_stress"]
    assert evasion["status"] == "available"
    assert evasion["rows_evaluated"] <= 80
    assert len(evasion["features_considered"]) <= 2
    assert evasion["maximum_observed_feature_delta_iqr"] <= 0.10 + 1e-9
    assert evasion["threshold_reselected"] is False
    assert evasion["model_refitted"] is False
    assert evasion["calibrator_refitted"] is False
    assert evasion["score_queries"] <= 2 * 2 * 2
    assert 0.0 <= evasion["evasion_rate"] <= 1.0


def test_bounded_evasion_does_not_jump_outliers_to_training_quantile_bounds():
    frame = make_evaluation_frame(rows=250)
    frame.loc[0, "amount"] = 100.0
    frame.loc[0, "velocity"] = 100.0
    bundle = make_bundle()

    report = run_robustness_audit(
        frame,
        bundle,
        random_state=37,
        evasion_budget_iqr=0.01,
        max_evasion_rows=250,
        max_evasion_features=3,
        evasion_passes=1,
    )

    evasion = report["bounded_evasion_stress"]
    assert evasion["status"] == "available"
    assert evasion["infeasible_feature_coordinates_left_unchanged"] >= 2
    assert evasion["maximum_observed_feature_delta_iqr"] <= 0.01 + 1e-9


def test_bounded_evasion_stress_reports_no_alerts_without_querying_model():
    frame = make_evaluation_frame(rows=120)
    bundle = make_bundle()
    bundle["thresholds"]["simple"] = 1.1

    report = run_robustness_audit(frame, bundle, random_state=19)

    evasion = report["bounded_evasion_stress"]
    assert evasion["status"] == "no_baseline_alerts"
    assert evasion["rows_evaluated"] == 0
    assert evasion["evasion_rate"] is None
    assert evasion["threshold_reselected"] is False


def test_robustness_audit_is_reproducible_for_fixed_seed():
    frame = make_evaluation_frame()
    bundle = make_bundle()

    first = run_robustness_audit(frame, bundle, random_state=91)
    second = run_robustness_audit(frame, bundle, random_state=91)

    assert first["baseline"] == second["baseline"]
    assert first["scenarios"] == second["scenarios"]
    assert first["single_feature_median_ablations"] == second["single_feature_median_ablations"]
    assert first["bounded_evasion_stress"] == second["bounded_evasion_stress"]


def test_robustness_audit_does_not_mutate_input_or_training_reference():
    frame = make_evaluation_frame()
    original_frame = frame.copy(deep=True)
    bundle = make_bundle()
    original_reference = bundle["background_features"].copy(deep=True)

    run_robustness_audit(frame, bundle, random_state=13)

    pd.testing.assert_frame_equal(frame, original_frame)
    pd.testing.assert_frame_equal(bundle["background_features"], original_reference)


def test_robustness_audit_rejects_missing_features_and_single_class_data():
    frame = make_evaluation_frame()
    bundle = make_bundle()

    with pytest.raises(ValueError, match="missing required columns"):
        run_robustness_audit(frame.drop(columns=["velocity"]), bundle)

    single_class = frame.copy()
    single_class["Class"] = 0
    with pytest.raises(ValueError, match="both binary labels"):
        run_robustness_audit(single_class, bundle)


def test_robustness_audit_validates_noise_and_ablation_parameters():
    frame = make_evaluation_frame()
    bundle = make_bundle()

    with pytest.raises(ValueError, match="noise_levels"):
        run_robustness_audit(frame, bundle, noise_levels=(0.0, 0.05))
    with pytest.raises(ValueError, match="max_feature_ablations"):
        run_robustness_audit(frame, bundle, max_feature_ablations=-1)
    with pytest.raises(ValueError, match="random_state"):
        run_robustness_audit(frame, bundle, random_state=-1)
    with pytest.raises(ValueError, match="evasion_budget_iqr"):
        run_robustness_audit(frame, bundle, evasion_budget_iqr=0.0)
    with pytest.raises(ValueError, match="max_evasion_rows"):
        run_robustness_audit(frame, bundle, max_evasion_rows=0)
    with pytest.raises(ValueError, match="evasion_passes"):
        run_robustness_audit(frame, bundle, evasion_passes=4)
