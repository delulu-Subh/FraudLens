"""Expanding-window model backtesting for chronological fraud datasets."""

from __future__ import annotations

import hashlib
import platform
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version

import numpy as np
import pandas as pd

from fraudlens.data.schema import validate_binary_dataset
from fraudlens.data.split import rolling_origin_splits
from fraudlens.metrics import (
    bootstrap_metric_intervals,
    choose_cost_threshold,
    evaluate_calibration,
    evaluate_scores,
    joint_time_entity_bootstrap_metric_intervals,
    time_block_bootstrap_metric_intervals,
)
from fraudlens.models.calibration import apply_score_calibrator, fit_score_calibrator
from fraudlens.models.factory import (
    DEFAULT_BACKTEST_MODELS,
    MODEL_CATALOG,
    build_isolation_forest,
    build_supervised_models,
)

SUMMARY_METRICS = (
    "average_precision",
    "brier_score",
    "log_loss",
    "expected_calibration_error",
    "max_calibration_error",
    "roc_auc",
    "precision",
    "recall",
    "f1",
    "estimated_operating_cost",
    "alert_rate",
    "fraud_rate",
    "precision_at_1_0pct",
    "recall_at_1_0pct",
    "precision_at_10",
    "recall_at_10",
    "precision_at_50",
    "recall_at_50",
    "precision_at_100",
    "recall_at_100",
    "validation_average_precision",
    "validation_roc_auc",
    "validation_precision",
    "validation_recall",
    "validation_estimated_cost",
    "validation_alert_rate",
)

DEFAULT_COST_SENSITIVITY_RATIOS = (10.0, 50.0, 100.0, 500.0)


def _cost_sensitivity_report(rows: list[dict]) -> dict:
    """Summarize validation-selected operating points under alternative cost ratios.

    Scenario weights are normalized to FP=1 and FN=ratio. Threshold selection
    uses validation labels; test outcomes are included only for post-selection
    reporting and never participate in scenario ranking.
    """
    scenarios = []
    all_ranks: dict[str, list[int]] = {}
    all_top_ranks: dict[str, int] = {}
    ratios = sorted({float(row["false_negative_to_false_positive_ratio"]) for row in rows})

    for ratio in ratios:
        selected = [dict(row) for row in rows if row["false_negative_to_false_positive_ratio"] == ratio]
        fold_numbers = sorted({int(row["fold"]) for row in selected})
        for fold_number in fold_numbers:
            fold_rows = [row for row in selected if int(row["fold"]) == fold_number]
            ranked = sorted(
                fold_rows,
                key=lambda row: (
                    row["validation_estimated_cost"],
                    -row["validation_average_precision"],
                    row["validation_alerts"],
                    row["model"],
                ),
            )
            for rank, row in enumerate(ranked, start=1):
                row["validation_rank"] = rank
                all_ranks.setdefault(row["model"], []).append(rank)
                if rank == 1:
                    all_top_ranks[row["model"]] = all_top_ranks.get(row["model"], 0) + 1

        model_summary = []
        for model_name in sorted({row["model"] for row in selected}):
            group = [row for row in selected if row["model"] == model_name]
            ranks = np.asarray([row["validation_rank"] for row in group], dtype=float)
            summary = {
                "model": model_name,
                "folds": len(group),
                "validation_rank_mean": float(ranks.mean()),
                "validation_rank_std": float(ranks.std(ddof=1)) if len(ranks) > 1 else 0.0,
                "validation_top_rank_count": int(np.sum(ranks == 1)),
                "validation_top_rank_rate": float(np.mean(ranks == 1)),
                "validation_estimated_cost_mean": float(np.mean([r["validation_estimated_cost"] for r in group])),
                "validation_average_precision_mean": float(np.mean([r["validation_average_precision"] for r in group])),
                "validation_alert_rate_mean": float(np.mean([r["validation_alert_rate"] for r in group])),
                "validation_threshold_mean": float(np.mean([r["threshold_selected_on_validation"] for r in group])),
                "test_estimated_operating_cost_mean": float(np.mean([r["test_estimated_operating_cost"] for r in group])),
                "test_alert_rate_mean": float(np.mean([r["test_alert_rate"] for r in group])),
                "test_average_precision_mean": float(np.mean([r["test_average_precision"] for r in group])),
            }
            model_summary.append(summary)

        leaderboard = sorted(
            model_summary,
            key=lambda row: (
                row["validation_rank_mean"],
                -row["validation_top_rank_count"],
                row["validation_estimated_cost_mean"],
                -row["validation_average_precision_mean"],
                row["model"],
            ),
        )
        for rank, row in enumerate(leaderboard, start=1):
            row["overall_validation_rank"] = rank

        scenarios.append({
            "false_positive_cost": 1.0,
            "false_negative_cost": float(ratio),
            "false_negative_to_false_positive_ratio": float(ratio),
            "fold_results": sorted(selected, key=lambda row: (row["fold"], row["model"])),
            "model_summary": model_summary,
            "validation_leaderboard": leaderboard,
        })

    stability = []
    for model_name, values in sorted(all_ranks.items()):
        rank_values = np.asarray(values, dtype=float)
        top_count = all_top_ranks.get(model_name, 0)
        stability.append({
            "model": model_name,
            "scenario_fold_observations": int(len(values)),
            "mean_validation_rank_across_scenarios": float(rank_values.mean()),
            "validation_rank_std_across_scenarios": float(rank_values.std(ddof=1)) if len(values) > 1 else 0.0,
            "first_place_count_across_scenarios": int(top_count),
            "first_place_rate_across_scenarios": float(top_count / len(values)) if values else 0.0,
        })
    stability.sort(
        key=lambda row: (
            row["mean_validation_rank_across_scenarios"],
            -row["first_place_count_across_scenarios"],
            row["model"],
        )
    )
    for rank, row in enumerate(stability, start=1):
        row["cross_scenario_rank"] = rank

    return {
        "method": "validation_threshold_sensitivity_normalized_false_positive_cost",
        "interpretation": "False-positive cost is normalized to 1.0; false-negative cost equals the configured ratio. Thresholds and ranks use validation labels only. Test metrics are reporting-only.",
        "scenarios": scenarios,
        "cross_scenario_model_stability": stability,
    }


def _model_scores(model, X: pd.DataFrame) -> np.ndarray:
    if hasattr(model, "predict_proba"):
        return np.asarray(model.predict_proba(X)[:, 1], dtype=float)
    if hasattr(model, "decision_function"):
        # Binary classifier margins are oriented toward class 1. Anomaly
        # estimators are handled explicitly and invert their scores separately.
        return np.asarray(model.decision_function(X), dtype=float)
    raise TypeError(f"Model {type(model).__name__} does not expose a supported score method.")


def _package_version(package: str) -> str | None:
    try:
        return version(package)
    except PackageNotFoundError:
        return None


def _period_summary(X: pd.DataFrame, time_column: str, time_range: dict | None) -> dict:
    result = {"rows": int(len(X))}
    if time_range:
        result.update(time_range)
    elif time_column in X.columns:
        result["time_min"] = str(X[time_column].min())
        result["time_max"] = str(X[time_column].max())
    return result


def _class_counts(y: pd.Series) -> dict[str, int]:
    counts = y.value_counts().sort_index()
    return {str(label): int(count) for label, count in counts.items()}


def _rank_validation_models(rows: list[dict]) -> None:
    """Assign deterministic, fold-local ranks using validation metrics only."""
    fold_numbers = sorted({int(row["fold"]) for row in rows})
    for fold_number in fold_numbers:
        fold_rows = [row for row in rows if int(row["fold"]) == fold_number]
        ranked = sorted(
            fold_rows,
            key=lambda row: (
                row["validation_estimated_cost"],
                -row["validation_average_precision"],
                row["validation_alerts"],
                row["model"],
            ),
        )
        for rank, row in enumerate(ranked, start=1):
            row["validation_rank"] = rank


def _summarize_results(rows: list[dict]) -> list[dict]:
    frame = pd.DataFrame(rows)
    summaries = []
    for model_name, group in frame.groupby("model", sort=True):
        summary = {"model": model_name, "folds": int(len(group))}
        for metric in SUMMARY_METRICS:
            values = group[metric].astype(float).to_numpy()
            summary[f"{metric}_mean"] = float(np.mean(values))
            summary[f"{metric}_std"] = float(np.std(values, ddof=1)) if len(values) > 1 else 0.0
            summary[f"{metric}_min"] = float(np.min(values))
            summary[f"{metric}_max"] = float(np.max(values))

        ranks = group["validation_rank"].astype(int).to_numpy()
        summary["validation_rank_mean"] = float(np.mean(ranks))
        summary["validation_rank_std"] = float(np.std(ranks, ddof=1)) if len(ranks) > 1 else 0.0
        summary["validation_rank_median"] = float(np.median(ranks))
        summary["validation_top_rank_count"] = int(np.sum(ranks == 1))
        summary["validation_top_2_count"] = int(np.sum(ranks <= 2))
        summary["validation_top_rank_rate"] = float(np.mean(ranks == 1))

        summary["test_rows_total"] = int(group["test_rows"].sum())
        summary["test_fraud_total"] = int(group["test_fraud_count"].sum())
        summary["test_alerts_total"] = int(group["alerts"].sum())
        summary["test_true_positives_total"] = int(group["true_positives"].sum())
        summary["test_false_positives_total"] = int(group["false_positives"].sum())
        summary["test_false_negatives_total"] = int(group["false_negatives"].sum())
        summaries.append(summary)
    return summaries


def _validation_leaderboard(summaries: list[dict]) -> list[dict]:
    """Build a cross-fold ranking from validation-only stability statistics."""
    leaderboard = [
        {
            "model": item["model"],
            "folds": item["folds"],
            "mean_validation_rank": item["validation_rank_mean"],
            "std_validation_rank": item["validation_rank_std"],
            "median_validation_rank": item["validation_rank_median"],
            "validation_top_rank_count": item["validation_top_rank_count"],
            "validation_top_2_count": item["validation_top_2_count"],
            "validation_top_rank_rate": item["validation_top_rank_rate"],
            "validation_estimated_cost_mean": item["validation_estimated_cost_mean"],
            "validation_average_precision_mean": item["validation_average_precision_mean"],
            "validation_roc_auc_mean": item["validation_roc_auc_mean"],
        }
        for item in summaries
    ]
    leaderboard.sort(
        key=lambda item: (
            item["mean_validation_rank"],
            -item["validation_top_rank_count"],
            item["validation_estimated_cost_mean"],
            -item["validation_average_precision_mean"],
            item["model"],
        )
    )
    for rank, item in enumerate(leaderboard, start=1):
        item["overall_validation_rank"] = rank
    return leaderboard


def run_walk_forward_backtest(
    frame: pd.DataFrame,
    *,
    target_column: str | None = None,
    exclude_columns: list[str] | None = None,
    time_column: str = "Time",
    n_splits: int = 3,
    min_train_fraction: float = 0.50,
    model_names: list[str] | None = None,
    include_isolation_forest: bool = False,
    false_positive_cost: float = 5.0,
    false_negative_cost: float = 500.0,
    review_capacity: int | None = None,
    random_state: int = 42,
    cost_sensitivity_ratios: list[float] | None = None,
    entity_column: str | None = None,
    bootstrap_replicates: int = 200,
    time_block_size: int | None = None,
    entity_disjoint: bool = False,
) -> dict:
    """Fit, calibrate, threshold and evaluate on four separate chronological blocks.

    Each fold fits its estimator on historical training rows, fits a sigmoid
    calibrator on a later calibration block, selects the operating threshold on
    the following validation block and evaluates once on the still-later test block.
    Fold-local and cross-fold model ranks use validation metrics only. Test outcomes
    are reported for evaluation and are never used for model selection.
    """
    if false_positive_cost < 0 or false_negative_cost < 0:
        raise ValueError("Misclassification costs must be non-negative.")
    if review_capacity is not None and review_capacity < 0:
        raise ValueError("review_capacity must be non-negative.")
    if random_state < 0:
        raise ValueError("random_state must be non-negative.")
    if not isinstance(entity_disjoint, bool):
        raise ValueError("entity_disjoint must be a boolean.")
    if entity_disjoint and entity_column is None:
        raise ValueError("entity_disjoint requires entity_column.")
    if isinstance(bootstrap_replicates, bool) or not isinstance(bootstrap_replicates, int) or bootstrap_replicates < 0:
        raise ValueError("bootstrap_replicates must be a non-negative integer.")
    if bootstrap_replicates not in (0,) and bootstrap_replicates < 30:
        raise ValueError("bootstrap_replicates must be 0 or at least 30.")
    if time_block_size is not None and (
        isinstance(time_block_size, bool)
        or not isinstance(time_block_size, int)
        or time_block_size < 1
    ):
        raise ValueError("time_block_size must be a positive integer or None.")
    try:
        ratios = [
            float(value)
            for value in (
                DEFAULT_COST_SENSITIVITY_RATIOS
                if cost_sensitivity_ratios is None
                else cost_sensitivity_ratios
            )
        ]
    except (TypeError, ValueError) as exc:
        raise ValueError("cost_sensitivity_ratios must contain numeric values.") from exc
    if not ratios or any(not np.isfinite(value) or value <= 0 for value in ratios):
        raise ValueError("cost_sensitivity_ratios must contain positive finite numbers.")
    if len(set(ratios)) != len(ratios):
        raise ValueError("cost_sensitivity_ratios must be unique.")
    ratios = sorted(ratios)

    feature_exclusions = list(exclude_columns or [])
    if entity_column is not None:
        if not isinstance(entity_column, str) or not entity_column.strip():
            raise ValueError("entity_column must be a non-empty column name.")
        if entity_column not in frame.columns:
            raise ValueError(f"Entity column {entity_column!r} does not exist.")
        if entity_column == time_column:
            raise ValueError("entity_column cannot be the chronological time column.")
        if frame[entity_column].isna().any():
            raise ValueError(f"Entity column {entity_column!r} contains missing values.")
        for raw_value in frame[entity_column].to_numpy():
            value = raw_value.item() if isinstance(raw_value, np.generic) else raw_value
            if isinstance(value, bool) or not (
                isinstance(value, (str, int, float))
                and (not isinstance(value, str) or bool(value.strip()))
                and (not isinstance(value, float) or np.isfinite(value))
            ):
                raise ValueError("Entity IDs must be non-empty strings or finite numeric values.")
        if entity_column not in feature_exclusions:
            feature_exclusions.append(entity_column)

    clean, profile = validate_binary_dataset(
        frame,
        target_column,
        exclude_columns=feature_exclusions,
    )
    if entity_column == profile.target_column:
        raise ValueError("entity_column cannot be the target column.")
    folds = rolling_origin_splits(
        clean,
        list(profile.feature_columns),
        profile.target_column,
        time_column=time_column,
        n_splits=n_splits,
        min_train_fraction=min_train_fraction,
        entity_column=entity_column,
        entity_disjoint=entity_disjoint,
    )
    requested_models = model_names or list(DEFAULT_BACKTEST_MODELS)
    if not requested_models or len(set(requested_models)) != len(requested_models):
        raise ValueError("Provide one or more unique model names.")
    supported_names = set(MODEL_CATALOG)
    unknown = sorted(set(requested_models) - supported_names)
    if unknown:
        raise ValueError(f"Unsupported supervised model names: {unknown}")

    fold_results: list[dict] = []
    cost_sensitivity_rows: list[dict] = []
    available_model_names: set[str] = set()

    for fold_index, split in enumerate(folds):
        candidates = build_supervised_models(
            split.y_train,
            random_state=random_state + fold_index,
        )
        missing = sorted(set(requested_models) - set(candidates))
        if missing:
            raise ValueError(
                f"Requested models are unavailable in this environment: {missing}. "
                "Install the corresponding optional dependency or remove the model from --models."
            )

        fold_models = {name: candidates[name] for name in requested_models}
        if include_isolation_forest:
            legitimate_train = split.X_train.loc[split.y_train == 0]
            if len(legitimate_train) < 100:
                raise ValueError(
                    f"Fold {fold_index + 1} has fewer than 100 legitimate training rows "
                    "for Isolation Forest."
                )
            fold_models["isolation_forest"] = build_isolation_forest(
                contamination=min(max(float(split.y_train.mean()), 0.001), 0.5),
                random_state=random_state + fold_index,
            )

        for model_index, (model_name, model) in enumerate(fold_models.items()):
            if model_name == "isolation_forest":
                model.fit(legitimate_train)
                calibration_raw = -np.asarray(model.decision_function(split.X_calibration), dtype=float)
            else:
                model.fit(split.X_train, split.y_train)
                calibration_raw = _model_scores(model, split.X_calibration)
            calibrator = fit_score_calibrator(
                split.y_calibration, calibration_raw, random_state=random_state + fold_index
            )
            if model_name == "isolation_forest":
                valid_raw = -np.asarray(model.decision_function(split.X_valid), dtype=float)
                test_raw = -np.asarray(model.decision_function(split.X_test), dtype=float)
            else:
                valid_raw = _model_scores(model, split.X_valid)
                test_raw = _model_scores(model, split.X_test)
            validation_scores = apply_score_calibrator(calibrator, valid_raw)
            test_scores = apply_score_calibrator(calibrator, test_raw)
            for ratio in ratios:
                sensitivity_threshold, sensitivity_validation = choose_cost_threshold(
                    split.y_valid, validation_scores, 1.0, ratio, review_capacity
                )
                sensitivity_test = evaluate_scores(
                    split.y_test, test_scores, sensitivity_threshold, 1.0, ratio
                )
                cost_sensitivity_rows.append({
                    "fold": fold_index + 1,
                    "model": model_name,
                    "false_positive_cost": 1.0,
                    "false_negative_cost": float(ratio),
                    "false_negative_to_false_positive_ratio": float(ratio),
                    "threshold_selected_on_validation": float(sensitivity_threshold),
                    "validation_estimated_cost": float(sensitivity_validation["estimated_operating_cost"]),
                    "validation_average_precision": float(sensitivity_validation["average_precision"]),
                    "validation_alerts": int(sensitivity_validation["alerts"]),
                    "validation_alert_rate": float(sensitivity_validation["alert_rate"]),
                    "validation_precision": float(sensitivity_validation["precision"]),
                    "validation_recall": float(sensitivity_validation["recall"]),
                    "test_estimated_operating_cost": float(sensitivity_test["estimated_operating_cost"]),
                    "test_alert_rate": float(sensitivity_test["alert_rate"]),
                    "test_alerts": int(sensitivity_test["alerts"]),
                    "test_average_precision": float(sensitivity_test["average_precision"]),
                    "test_precision": float(sensitivity_test["precision"]),
                    "test_recall": float(sensitivity_test["recall"]),
                    "test_f1": float(sensitivity_test["f1"]),
                    "test_true_positives": int(sensitivity_test["true_positives"]),
                    "test_false_positives": int(sensitivity_test["false_positives"]),
                    "test_false_negatives": int(sensitivity_test["false_negatives"]),
                })
            threshold, validation_metrics = choose_cost_threshold(
                split.y_valid,
                validation_scores,
                false_positive_cost,
                false_negative_cost,
                review_capacity,
            )
            test_metrics = evaluate_scores(
                split.y_test,
                test_scores,
                threshold,
                false_positive_cost,
                false_negative_cost,
            )
            if bootstrap_replicates == 0:
                time_block_uncertainty = {
                    "status": "disabled",
                    "method": "moving_block_bootstrap_timestamp_groups",
                    "intervals": {},
                }
                entity_uncertainty = {
                    "status": "disabled" if entity_column else "not_requested",
                    "method": "whole_entity_cluster_bootstrap",
                    "intervals": {},
                }
            else:
                time_block_uncertainty = time_block_bootstrap_metric_intervals(
                    split.y_test,
                    test_scores,
                    threshold,
                    split.time_test,
                    false_positive_cost,
                    false_negative_cost,
                    n_bootstrap=bootstrap_replicates,
                    random_state=random_state + 5000 + fold_index * 1000 + model_index,
                    block_size=time_block_size,
                ) if split.time_test is not None else {
                    "status": "unavailable_no_test_timestamps",
                    "method": "moving_block_bootstrap_timestamp_groups",
                    "intervals": {},
                }
                if entity_column is None:
                    entity_uncertainty = {
                        "status": "not_requested",
                        "method": "whole_entity_cluster_bootstrap",
                        "intervals": {},
                    }
                elif split.entity_test is None:
                    entity_uncertainty = {
                        "status": "unavailable_no_test_entity_ids",
                        "method": "whole_entity_cluster_bootstrap",
                        "intervals": {},
                    }
                else:
                    try:
                        entity_intervals = bootstrap_metric_intervals(
                            split.y_test,
                            test_scores,
                            threshold,
                            false_positive_cost,
                            false_negative_cost,
                            n_bootstrap=bootstrap_replicates,
                            random_state=random_state + 9000 + fold_index * 1000 + model_index,
                            groups=split.entity_test.to_numpy(),
                        )
                        entity_uncertainty = {
                            "status": "available",
                            "method": "whole_entity_cluster_bootstrap_conditioned_on_cluster_label_composition",
                            "entity_count": int(split.entity_test.nunique()),
                            "accounts_for_time_block_dependence": False,
                            "train_test_entity_disjointness_checked": bool(entity_disjoint),
                            "entity_values_included_in_report": False,
                            "conditional_on_cluster_class_composition": True,
                            "intervals": entity_intervals,
                        }
                    except ValueError as exc:
                        if "at least 10 distinct entities" not in str(exc):
                            raise
                        entity_uncertainty = {
                            "status": "insufficient_entities",
                            "method": "whole_entity_cluster_bootstrap",
                            "entity_count": int(split.entity_test.nunique()),
                            "minimum_entity_count": 10,
                            "intervals": {},
                        }
            if bootstrap_replicates == 0:
                joint_uncertainty = {
                    "status": "disabled",
                    "method": "crossed_moving_time_block_entity_cluster_product_weight_bootstrap",
                    "intervals": {},
                }
            elif entity_column is None:
                joint_uncertainty = {
                    "status": "not_requested",
                    "method": "crossed_moving_time_block_entity_cluster_product_weight_bootstrap",
                    "intervals": {},
                }
            elif split.time_test is None:
                joint_uncertainty = {
                    "status": "unavailable_no_test_timestamps",
                    "method": "crossed_moving_time_block_entity_cluster_product_weight_bootstrap",
                    "intervals": {},
                }
            elif split.entity_test is None:
                joint_uncertainty = {
                    "status": "unavailable_no_test_entity_ids",
                    "method": "crossed_moving_time_block_entity_cluster_product_weight_bootstrap",
                    "intervals": {},
                }
            else:
                joint_uncertainty = joint_time_entity_bootstrap_metric_intervals(
                    split.y_test,
                    test_scores,
                    threshold,
                    split.time_test,
                    split.entity_test,
                    false_positive_cost,
                    false_negative_cost,
                    n_bootstrap=bootstrap_replicates,
                    random_state=random_state + 13000 + fold_index * 1000 + model_index,
                    block_size=time_block_size,
                )
            joint_uncertainty["train_test_entity_disjointness_checked"] = bool(entity_disjoint)
            test_uncertainty = {
                "time_block_bootstrap": time_block_uncertainty,
                "entity_cluster_bootstrap": entity_uncertainty,
                "joint_time_entity_bootstrap": joint_uncertainty,
            }
            calibration_metrics = evaluate_calibration(split.y_test, test_scores)
            available_model_names.add(model_name)
            time_ranges = split.time_ranges or {}
            fold_results.append(
                {
                    "fold": fold_index + 1,
                    "model": model_name,
                    "split_strategy": split.strategy,
                    "split_metadata": split.split_metadata,
                    "train_period": _period_summary(
                        split.X_train, time_column, time_ranges.get("train")
                    ),
                    "calibration_period": _period_summary(
                        split.X_calibration, time_column, time_ranges.get("calibration")
                    ),
                    "validation_period": _period_summary(
                        split.X_valid, time_column, time_ranges.get("validation")
                    ),
                    "test_period": _period_summary(
                        split.X_test, time_column, time_ranges.get("test")
                    ),
                    "train_class_counts": _class_counts(split.y_train),
                    "calibration_class_counts": _class_counts(split.y_calibration),
                    "validation_class_counts": _class_counts(split.y_valid),
                    "test_class_counts": _class_counts(split.y_test),
                    "threshold_selected_on_validation": float(threshold),
                    "validation_estimated_cost": float(
                        validation_metrics["estimated_operating_cost"]
                    ),
                    "validation_average_precision": float(
                        validation_metrics["average_precision"]
                    ),
                    "validation_roc_auc": float(validation_metrics["roc_auc"]),
                    "validation_precision": float(validation_metrics["precision"]),
                    "validation_recall": float(validation_metrics["recall"]),
                    "validation_alerts": int(validation_metrics["alerts"]),
                    "validation_alert_rate": float(validation_metrics["alert_rate"]),
                    "test_rows": int(len(split.y_test)),
                    "test_fraud_count": int(split.y_test.sum()),
                    "brier_score": calibration_metrics["brier_score"],
                    "log_loss": calibration_metrics["log_loss"],
                    "expected_calibration_error": calibration_metrics["expected_calibration_error"],
                    "max_calibration_error": calibration_metrics["max_calibration_error"],
                    "test_calibration": calibration_metrics,
                    "test_uncertainty": test_uncertainty,
                    **test_metrics,
                }
            )

    _rank_validation_models(fold_results)
    canonical_hash = hashlib.sha256(
        pd.util.hash_pandas_object(clean, index=True).to_numpy().tobytes()
    ).hexdigest()
    summaries = _summarize_results(fold_results)
    validation_leaderboard = _validation_leaderboard(summaries)
    cost_sensitivity = _cost_sensitivity_report(cost_sensitivity_rows)
    return {
        "schema_version": 6,
        "created_at": datetime.now(UTC).isoformat(),
        "dataset_sha256": canonical_hash,
        "dataset_profile": profile.__dict__,
        "runtime_versions": {
            "python": platform.python_version(),
            "numpy": _package_version("numpy"),
            "pandas": _package_version("pandas"),
            "scikit_learn": _package_version("scikit-learn"),
            "xgboost": _package_version("xgboost"),
            "lightgbm": _package_version("lightgbm"),
            "catboost": _package_version("catboost"),
            "imbalanced_learn": _package_version("imbalanced-learn"),
        },
        "configuration": {
            "method": "expanding_window_walk_forward",
            "time_column": time_column,
            "folds": n_splits,
            "min_train_fraction": float(min_train_fraction),
            "models": sorted(available_model_names),
            "include_isolation_forest": bool(include_isolation_forest),
            "false_positive_cost": float(false_positive_cost),
            "false_negative_cost": float(false_negative_cost),
            "review_capacity": review_capacity,
            "random_state": int(random_state),
            "probability_calibration": "platt_sigmoid_on_separate_calibration_block",
            "threshold_policy": "minimum_validation_cost_per_fold",
            "model_selection_policy": (
                "mean_fold_validation_rank_then_validation_cost_then_validation_average_precision"
            ),
            "cost_sensitivity_ratios": ratios,
            "cost_sensitivity_cost_normalization": "false_positive_cost=1.0; false_negative_cost=ratio",
            "entity_column": entity_column,
            "bootstrap_replicates": int(bootstrap_replicates),
            "time_block_size": time_block_size,
            "entity_disjoint": bool(entity_disjoint),
            "time_block_size_policy": "ceil_cube_root_timestamp_groups" if time_block_size is None else "user_supplied_timestamp_groups",
            "uncertainty_methods": (["moving_block_bootstrap_timestamp_groups"] if bootstrap_replicates else []) + (["whole_entity_cluster_bootstrap"] if bootstrap_replicates and entity_column else []) + (["crossed_moving_time_block_entity_cluster_product_weight_bootstrap"] if bootstrap_replicates and entity_column else []),
        },
        "fold_results": fold_results,
        "model_summary": summaries,
        "validation_leaderboard": validation_leaderboard,
        "cost_sensitivity": cost_sensitivity,
        "limitations": [
            "The backtest is only as representative as the available chronological history.",
            "The default Kaggle credit-card benchmark spans approximately two days.",
            "Fold windows are not independent; later training windows include previously observed periods.",
            "Cross-fold metric means, standard deviations and rank frequencies are descriptive stability summaries, not confidence intervals.",
            "Fold-local sigmoid calibrators can differ; probabilities are not pooled across folds.",
            "Time-block intervals are conditional on each held-out fold, its fitted model and its validation-selected threshold; they do not include model-refit or threshold-selection uncertainty.",
            "Moving-block intervals assume locally stable dependence within each held-out window and are suppressed when too few timestamp groups or successful class-support replicates exist.",
            "Entity-cluster intervals condition on observed cluster label-composition strata and do not enforce entity-disjoint periods unless the explicit purged entity-disjoint option is enabled.",
            "The crossed time/entity bootstrap is a research diagnostic conditional on fixed models and thresholds; its percentile bounds are not guaranteed to have nominal coverage under arbitrary dependence or regime change.",
            "Entity-disjoint walk-forward mode purges every entity whose observed history crosses a fold partition boundary; this can materially reduce usable data and cause a fold to fail class-support checks.",
            "Costs are user-supplied assumptions, not verified bank economics.",
            "Cost-sensitivity scenarios normalize false-positive cost to 1.0 and vary false-negative cost by the configured ratio; rankings are validation-only and scenario outputs are not verified bank economics.",
            "No model or threshold is selected using a fold's future test outcomes.",
        ],
    }
