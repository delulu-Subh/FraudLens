"""Controlled, label-fixed robustness diagnostics for trained fraud models.

This module never refits a model, recalibrates scores, or selects a new threshold.
It applies deterministic synthetic feature perturbations to a labelled evaluation
dataset and compares the resulting scores to the unmodified evaluation baseline.
"""
from __future__ import annotations

import hashlib
from collections.abc import Sequence

import numpy as np
import pandas as pd

from fraudlens.data.schema import validate_binary_dataset
from fraudlens.metrics import evaluate_scores
from fraudlens.scoring import score_dataframe

_METRIC_FIELDS = (
    "average_precision",
    "roc_auc",
    "precision",
    "recall",
    "f1",
    "true_positives",
    "false_positives",
    "true_negatives",
    "false_negatives",
    "estimated_operating_cost",
    "alerts",
    "alert_rate",
    "precision_at_1_0pct",
    "recall_at_1_0pct",
    "precision_at_2_0pct",
    "recall_at_2_0pct",
)


def _dataset_sha256(frame: pd.DataFrame) -> str:
    digest = hashlib.sha256()
    digest.update(pd.util.hash_pandas_object(frame, index=True).to_numpy().tobytes())
    return digest.hexdigest()


def _scores_in_input_order(
    frame: pd.DataFrame,
    bundle: dict,
    model_name: str,
) -> np.ndarray:
    """Score through the same production scoring path and restore input row order."""
    row_id = "__fraudlens_robustness_row_id"
    while row_id in frame.columns:
        row_id = f"_{row_id}"
    scoring_frame = frame.copy()
    scoring_frame[row_id] = np.arange(len(scoring_frame), dtype=np.int64)
    scored = score_dataframe(scoring_frame, bundle, model_name)
    ordered = scored.sort_values(row_id, kind="mergesort")
    values = ordered["model_score"].to_numpy(dtype=float)
    if values.shape != (len(frame),) or not np.isfinite(values).all():
        raise ValueError("The selected model returned an invalid robustness score vector.")
    return values


def _rank_correlation(left: np.ndarray, right: np.ndarray) -> float | None:
    left_rank = pd.Series(left).rank(method="average").to_numpy(dtype=float)
    right_rank = pd.Series(right).rank(method="average").to_numpy(dtype=float)
    if np.std(left_rank) == 0 or np.std(right_rank) == 0:
        return None
    correlation = float(np.corrcoef(left_rank, right_rank)[0, 1])
    return correlation if np.isfinite(correlation) else None


def _score_drift(
    baseline_scores: np.ndarray,
    perturbed_scores: np.ndarray,
    labels: np.ndarray,
    threshold: float,
) -> dict:
    baseline_alerts = baseline_scores >= threshold
    perturbed_alerts = perturbed_scores >= threshold
    fraud_rows = labels == 1
    legitimate_rows = labels == 0
    fraud_count = int(fraud_rows.sum())
    legitimate_count = int(legitimate_rows.sum())
    return {
        "mean_absolute_score_change": float(
            np.mean(np.abs(perturbed_scores - baseline_scores))
        ),
        "p95_absolute_score_change": float(
            np.quantile(np.abs(perturbed_scores - baseline_scores), 0.95)
        ),
        "max_absolute_score_change": float(
            np.max(np.abs(perturbed_scores - baseline_scores))
        ),
        "spearman_rank_correlation": _rank_correlation(
            baseline_scores, perturbed_scores
        ),
        "decision_flip_rate": float(np.mean(baseline_alerts != perturbed_alerts)),
        "fraud_alerts_lost_rate": float(
            np.sum(fraud_rows & baseline_alerts & ~perturbed_alerts)
            / max(fraud_count, 1)
        ),
        "new_legitimate_alert_rate": float(
            np.sum(legitimate_rows & ~baseline_alerts & perturbed_alerts)
            / max(legitimate_count, 1)
        ),
    }


def _metrics(
    labels: np.ndarray,
    scores: np.ndarray,
    threshold: float,
    false_positive_cost: float,
    false_negative_cost: float,
) -> dict:
    raw = evaluate_scores(
        labels,
        scores,
        threshold,
        false_positive_cost,
        false_negative_cost,
    )
    return {name: raw[name] for name in _METRIC_FIELDS}


def run_robustness_audit(
    frame: pd.DataFrame,
    bundle: dict,
    *,
    target_column: str | None = None,
    model_name: str | None = None,
    random_state: int = 42,
    noise_levels: Sequence[float] = (0.01, 0.05),
    max_feature_ablations: int = 20,
) -> dict:
    """Run fixed-model perturbation diagnostics on a separate labelled dataset.

    Noise magnitudes are multiples of each feature's training-reference IQR.
    Other diagnostics clip to training-reference quantiles, independently permute
    feature columns, or replace one feature at a time with its training median.
    The evaluation labels are held fixed for sensitivity analysis; the transformations
    are synthetic and are not asserted to preserve real-world fraud labels.
    """
    if not isinstance(bundle, dict):
        raise ValueError("A loaded FraudLens model bundle is required.")
    if (
        isinstance(random_state, bool)
        or not isinstance(random_state, int)
        or random_state < 0
    ):
        raise ValueError("random_state must be a non-negative integer.")
    if (
        isinstance(max_feature_ablations, bool)
        or not isinstance(max_feature_ablations, int)
        or max_feature_ablations < 0
    ):
        raise ValueError("max_feature_ablations must be a non-negative integer.")

    try:
        levels = tuple(float(level) for level in noise_levels)
    except (TypeError, ValueError) as exc:
        raise ValueError("noise_levels must be a sequence of positive finite numbers.") from exc
    if not levels or any(not np.isfinite(level) or not 0 < level <= 1 for level in levels):
        raise ValueError("noise_levels must contain values in the interval (0, 1].")
    if len(set(levels)) != len(levels):
        raise ValueError("noise_levels must be unique.")

    features = list(bundle.get("feature_columns", []))
    if not features:
        raise ValueError("The model bundle has no feature schema.")
    selected_target = target_column or bundle.get("target_column")
    if not isinstance(selected_target, str) or not selected_target.strip():
        raise ValueError("A labelled evaluation target column is required.")
    missing = [name for name in [*features, selected_target] if name not in frame.columns]
    if missing:
        raise ValueError(f"Evaluation data is missing required columns: {missing}")

    # Deliberately validate only the declared model schema and target. Unused IDs
    # and operational metadata never become model inputs.
    evaluation_frame = frame[[*features, selected_target]].copy()
    clean, profile = validate_binary_dataset(
        evaluation_frame,
        target_column=selected_target,
        feature_columns=features,
    )
    X = clean[features].reset_index(drop=True)
    labels = clean[selected_target].to_numpy(dtype=int)
    chosen = model_name or bundle.get("champion")
    if chosen not in bundle.get("models", {}):
        raise ValueError(f"Unknown or unavailable model {chosen!r}.")
    if chosen not in bundle.get("thresholds", {}):
        raise ValueError(f"Model bundle has no fixed threshold for {chosen!r}.")

    threshold = float(bundle["thresholds"][chosen])
    if not np.isfinite(threshold):
        raise ValueError("The model bundle threshold must be finite.")
    assumptions = bundle.get("cost_assumptions", {})
    false_positive_cost = float(assumptions.get("false_positive_cost", 5.0))
    false_negative_cost = float(assumptions.get("false_negative_cost", 500.0))
    if (
        not np.isfinite(false_positive_cost)
        or not np.isfinite(false_negative_cost)
        or false_positive_cost < 0
        or false_negative_cost < 0
    ):
        raise ValueError("Model bundle cost assumptions must be finite and non-negative.")

    reference = bundle.get("background_features")
    if not isinstance(reference, pd.DataFrame):
        raise ValueError("The model bundle has no training-reference feature sample.")
    missing_reference = [name for name in features if name not in reference.columns]
    if missing_reference:
        raise ValueError(
            f"Training-reference feature sample is missing columns: {missing_reference}"
        )
    reference = reference[features].apply(pd.to_numeric, errors="coerce")
    if reference.empty or reference.isna().any().any():
        raise ValueError("Training-reference features are empty or contain invalid values.")
    reference_values = reference.to_numpy(dtype=float)
    if not np.isfinite(reference_values).all():
        raise ValueError("Training-reference features contain non-finite values.")

    baseline_scores = _scores_in_input_order(X, bundle, chosen)
    baseline_metrics = _metrics(
        labels,
        baseline_scores,
        threshold,
        false_positive_cost,
        false_negative_cost,
    )

    scenarios: list[dict] = []

    def add_scenario(
        name: str,
        description: str,
        perturbed: pd.DataFrame,
        *,
        seed: int | None = None,
    ) -> None:
        perturbed_scores = _scores_in_input_order(perturbed, bundle, chosen)
        perturbed_metrics = _metrics(
            labels,
            perturbed_scores,
            threshold,
            false_positive_cost,
            false_negative_cost,
        )
        metric_deltas = {
            field: float(perturbed_metrics[field] - baseline_metrics[field])
            for field in _METRIC_FIELDS
            if isinstance(baseline_metrics[field], (int, float))
        }
        scenarios.append(
            {
                "name": name,
                "description": description,
                "random_seed": seed,
                "threshold_reselected": False,
                "model_refitted": False,
                "metrics": perturbed_metrics,
                "metric_deltas_vs_baseline": metric_deltas,
                "score_drift": _score_drift(
                    baseline_scores,
                    perturbed_scores,
                    labels,
                    threshold,
                ),
            }
        )

    reference_iqr = reference.quantile(0.75) - reference.quantile(0.25)
    for level_index, level in enumerate(levels):
        rng = np.random.default_rng(random_state + level_index)
        noise = rng.normal(
            loc=0.0,
            scale=reference_iqr.to_numpy(dtype=float) * level,
            size=X.shape,
        )
        noisy = pd.DataFrame(
            X.to_numpy(dtype=float) + noise,
            columns=features,
            index=X.index,
        )
        add_scenario(
            f"independent_iqr_noise_{level:g}",
            (
                f"Adds independent Gaussian noise with standard deviation {level:g} "
                "times each feature's training-reference interquartile range."
            ),
            noisy,
            seed=random_state + level_index,
        )

    lower = reference.quantile(0.005)
    upper = reference.quantile(0.995)
    clipped = X.clip(lower=lower, upper=upper, axis="columns")
    add_scenario(
        "training_reference_tail_clipping",
        "Clips evaluation feature values to the training-reference 0.5th–99.5th percentiles.",
        clipped,
    )

    permutation_rng = np.random.default_rng(random_state + 10_000)
    permuted = X.copy()
    for column in features:
        permuted[column] = permutation_rng.permutation(permuted[column].to_numpy())
    add_scenario(
        "independent_feature_permutation",
        (
            "Independently permutes each feature column. Marginal distributions are preserved "
            "but cross-feature and feature-label relationships are disrupted; this is a "
            "destructive dependence diagnostic, not a plausible transaction generator."
        ),
        permuted,
        seed=random_state + 10_000,
    )

    feature_iqr = reference_iqr.sort_values(ascending=False, kind="mergesort")
    ablated_features = list(feature_iqr.head(max_feature_ablations).index)
    feature_ablation_results = []
    reference_medians = reference.median()
    for feature in ablated_features:
        ablated = X.copy()
        ablated[feature] = float(reference_medians[feature])
        scores = _scores_in_input_order(ablated, bundle, chosen)
        metrics = _metrics(
            labels,
            scores,
            threshold,
            false_positive_cost,
            false_negative_cost,
        )
        feature_ablation_results.append(
            {
                "feature": feature,
                "description": "Replaces this one feature with its training-reference median.",
                "metrics": metrics,
                "metric_deltas_vs_baseline": {
                    field: float(metrics[field] - baseline_metrics[field])
                    for field in _METRIC_FIELDS
                    if isinstance(baseline_metrics[field], (int, float))
                },
                "score_drift": _score_drift(baseline_scores, scores, labels, threshold),
            }
        )

    feature_ablation_results.sort(
        key=lambda item: (
            -item["score_drift"]["mean_absolute_score_change"],
            item["feature"],
        )
    )
    score_kind = (
        "calibrated_fraud_probability"
        if bundle.get("calibrators", {}).get(chosen) is not None
        else "uncalibrated_model_score"
    )
    return {
        "report_schema_version": 1,
        "status": "RESEARCH_DIAGNOSTIC_ONLY",
        "created_at": pd.Timestamp.now(tz="UTC").isoformat(),
        "model": chosen,
        "model_score_kind": score_kind,
        "feature_ablation_selection_policy": "descending_training_reference_iqr",
        "model_threshold": threshold,
        "threshold_source": "fixed_training_bundle_threshold",
        "decision_cost_assumptions": {
            "false_positive_cost": false_positive_cost,
            "false_negative_cost": false_negative_cost,
        },
        "evaluation_dataset": {
            "rows": int(len(clean)),
            "fraud_count": int(profile.fraud_count),
            "legitimate_count": int(profile.legitimate_count),
            "fraud_rate": float(profile.fraud_rate),
            "feature_columns": features,
            "sha256": _dataset_sha256(clean),
            "training_dataset_sha256": bundle.get("dataset_sha256"),
            "overlap_with_training_data_verified": False,
        },
        "training_reference": {
            "source": "bundle.background_features",
            "rows": int(len(reference)),
            "quantile_clipping": [0.005, 0.995],
        },
        "protocol": {
            "random_state": random_state,
            "noise_levels_in_iqr_units": list(levels),
            "max_feature_ablations": max_feature_ablations,
            "model_refitted": False,
            "calibrator_refitted": False,
            "threshold_reselected": False,
            "labels_held_fixed_for_sensitivity_analysis": True,
        },
        "baseline": baseline_metrics,
        "scenarios": scenarios,
        "single_feature_median_ablations": feature_ablation_results,
        "unablated_feature_count": int(len(features) - len(ablated_features)),
        "limitations": [
            "Supply a genuinely separate labelled evaluation dataset; the tool does not prove row-level independence from training data.",
            "Labels are held fixed to measure score sensitivity. Perturbations may change the underlying transaction meaning, so resulting metrics are not a claim of label-preserving real-world fraud performance.",
            "Synthetic feature noise, tail clipping, independent permutation and median ablation do not represent every adaptive adversary or fraud typology.",
            "The model, calibrator, threshold and operating-cost assumptions are held fixed. No retraining, recalibration or threshold optimization is performed.",
            "These diagnostics do not establish adversarial robustness, causal feature importance, production readiness or authority to decline transactions.",
            "The feature-permutation scenario intentionally destroys cross-feature dependence and must be interpreted as a destructive diagnostic, not a realistic sample of financial activity.",
        ],
    }
