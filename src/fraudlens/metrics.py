"""Rare-event metrics, threshold selection, and operating-cost evaluation."""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_score,
    recall_score,
    roc_auc_score,
)


def _confusion(y_true, y_pred) -> tuple[int, int, int, int]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return int(tn), int(fp), int(fn), int(tp)


def evaluate_scores(
    y_true,
    scores,
    threshold: float,
    false_positive_cost: float = 5.0,
    false_negative_cost: float = 500.0,
) -> dict[str, float | int]:
    y = np.asarray(y_true, dtype=int)
    values = np.asarray(scores, dtype=float)
    if y.ndim != 1 or values.ndim != 1 or len(y) != len(values) or len(y) == 0:
        raise ValueError("y_true and scores must be one-dimensional arrays of equal, non-zero length.")
    if not np.isfinite(values).all():
        raise ValueError("Scores must be finite.")
    if not set(np.unique(y)).issubset({0, 1}) or len(np.unique(y)) != 2:
        raise ValueError("y_true must contain both binary classes 0 and 1.")
    if not np.isfinite(threshold):
        raise ValueError("threshold must be finite.")
    if false_positive_cost < 0 or false_negative_cost < 0:
        raise ValueError("Misclassification costs must be non-negative.")

    pred = (values >= threshold).astype(int)
    tn, fp, fn, tp = _confusion(y, pred)
    total_cost = fp * false_positive_cost + fn * false_negative_cost
    ordered = np.argsort(values, kind="mergesort")[::-1]
    topk_metrics: dict[str, float | int] = {}

    # Percentage budgets make results comparable across differently sized test windows.
    for fraction in (0.001, 0.0025, 0.005, 0.01, 0.02):
        count = max(1, int(np.ceil(len(y) * fraction)))
        selected = ordered[:count]
        capture = int(y[selected].sum())
        key = str(fraction * 100).replace(".", "_")
        topk_metrics[f"precision_at_{key}pct"] = float(capture / count)
        topk_metrics[f"recall_at_{key}pct"] = float(capture / max(int(y.sum()), 1))

    # Absolute alert budgets are directly interpretable as investigator workload.
    for budget in (10, 25, 50, 100, 250, 500):
        count = min(budget, len(y))
        selected = ordered[:count]
        captured = int(y[selected].sum())
        topk_metrics[f"alerts_at_{budget}"] = int(count)
        topk_metrics[f"frauds_captured_at_{budget}"] = captured
        topk_metrics[f"precision_at_{budget}"] = float(captured / count)
        topk_metrics[f"recall_at_{budget}"] = float(captured / max(int(y.sum()), 1))

    return {
        "average_precision": float(average_precision_score(y, values)),
        "roc_auc": float(roc_auc_score(y, values)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "threshold": float(threshold),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "estimated_operating_cost": float(total_cost),
        "alerts": int(tp + fp),
        "alert_rate": float((tp + fp) / len(y)) if len(y) else 0.0,
        "fraud_rate": float(np.mean(y)) if len(y) else 0.0,
        **topk_metrics,
    }


def bootstrap_metric_intervals(
    y_true,
    scores,
    threshold: float,
    false_positive_cost: float = 5.0,
    false_negative_cost: float = 500.0,
    *,
    n_bootstrap: int = 200,
    random_state: int = 42,
    confidence_level: float = 0.95,
    groups=None,
) -> dict[str, dict[str, float | int | bool | str | dict[str, int]]]:
    """Estimate percentile intervals on a held-out test set.

    Without groups, this is a stratified row bootstrap that conditions on the
    observed class counts. With groups, whole entities are sampled within
    negative-only, positive-only and mixed-label entity strata. This preserves
    every sampled entity's rows and conditions on the observed number of entity
    clusters in each label-composition stratum.

    Entity-cluster intervals account for within-entity dependence in the test
    sample. They do not create entity-disjoint train/test partitions or account
    for temporal dependence between observations.
    """
    y = np.asarray(y_true, dtype=int)
    values = np.asarray(scores, dtype=float)
    if y.ndim != 1 or values.ndim != 1 or len(y) != len(values) or len(y) == 0:
        raise ValueError("y_true and scores must be one-dimensional arrays of equal, non-zero length.")
    if not np.isfinite(values).all():
        raise ValueError("Scores must be finite.")
    if not set(np.unique(y)).issubset({0, 1}) or len(np.unique(y)) != 2:
        raise ValueError("Bootstrap requires both binary classes 0 and 1.")
    if isinstance(n_bootstrap, bool) or not isinstance(n_bootstrap, (int, np.integer)) or n_bootstrap < 1:
        raise ValueError("n_bootstrap must be an integer of at least 1.")
    if not np.isfinite(threshold):
        raise ValueError("threshold must be finite.")
    if (
        not np.isfinite(false_positive_cost)
        or not np.isfinite(false_negative_cost)
        or false_positive_cost < 0
        or false_negative_cost < 0
    ):
        raise ValueError("Misclassification costs must be finite and non-negative.")
    if not np.isfinite(confidence_level) or not 0 < confidence_level < 1:
        raise ValueError("confidence_level must be between 0 and 1.")

    entity_clusters: list[list[int]] | None = None
    cluster_strata: dict[str, int] = {}
    if groups is not None:
        group_values = np.asarray(groups, dtype=object)
        if group_values.ndim != 1 or len(group_values) != len(y):
            raise ValueError("groups must be a one-dimensional array matching y_true.")
        grouped_rows: dict[tuple[str, object], list[int]] = {}
        for row_index, raw_value in enumerate(group_values):
            value = raw_value.item() if isinstance(raw_value, np.generic) else raw_value
            if isinstance(value, bool) or value is None:
                raise ValueError("Entity group IDs must be non-empty strings or finite numeric values.")
            if isinstance(value, str):
                if not value.strip():
                    raise ValueError("Entity group IDs must be non-empty strings or finite numeric values.")
            elif isinstance(value, (int, float)):
                if not np.isfinite(value):
                    raise ValueError("Entity group IDs must be non-empty strings or finite numeric values.")
            else:
                raise ValueError("Entity group IDs must be non-empty strings or finite numeric values.")
            key = (type(value).__name__, value)
            grouped_rows.setdefault(key, []).append(row_index)

        if len(grouped_rows) < 10:
            raise ValueError("Entity-cluster bootstrap requires at least 10 distinct entities.")
        strata: dict[str, list[list[int]]] = {
            "negative_only": [],
            "positive_only": [],
            "mixed": [],
        }
        for indices in grouped_rows.values():
            cluster_labels = y[np.asarray(indices, dtype=int)]
            has_negative = bool(np.any(cluster_labels == 0))
            has_positive = bool(np.any(cluster_labels == 1))
            stratum = "mixed" if has_negative and has_positive else (
                "positive_only" if has_positive else "negative_only"
            )
            strata[stratum].append(indices)
        cluster_strata = {name: len(items) for name, items in strata.items()}
        entity_clusters = [
            cluster
            for stratum_clusters in strata.values()
            for cluster in stratum_clusters
        ]

    negative_indices = np.flatnonzero(y == 0)
    positive_indices = np.flatnonzero(y == 1)
    rng = np.random.default_rng(random_state)
    metric_names = (
        "average_precision",
        "precision",
        "recall",
        "estimated_operating_cost",
        "precision_at_1_0pct",
        "recall_at_1_0pct",
    )
    samples = {name: np.empty(n_bootstrap, dtype=float) for name in metric_names}

    for replicate in range(n_bootstrap):
        if entity_clusters is None:
            sampled_indices = np.concatenate(
                [
                    rng.choice(negative_indices, size=len(negative_indices), replace=True),
                    rng.choice(positive_indices, size=len(positive_indices), replace=True),
                ]
            )
        else:
            sampled_parts = []
            offset = 0
            for stratum_count in cluster_strata.values():
                current_clusters = entity_clusters[offset : offset + stratum_count]
                offset += stratum_count
                if not current_clusters:
                    continue
                selected = rng.integers(0, len(current_clusters), size=len(current_clusters))
                sampled_parts.extend(current_clusters[int(index)] for index in selected)
            sampled_indices = np.asarray(
                [index for cluster in sampled_parts for index in cluster],
                dtype=int,
            )
        rng.shuffle(sampled_indices)
        sampled_y = y[sampled_indices]
        sampled_scores = values[sampled_indices]
        predicted = sampled_scores >= threshold
        true_positives = int(np.sum(predicted & (sampled_y == 1)))
        false_positives = int(np.sum(predicted & (sampled_y == 0)))
        false_negatives = int(np.sum(~predicted & (sampled_y == 1)))
        positive_count = int(np.sum(sampled_y == 1))
        precision = true_positives / max(true_positives + false_positives, 1)
        recall = true_positives / max(positive_count, 1)
        ranked = np.argsort(sampled_scores, kind="mergesort")[::-1]
        top_count = max(1, int(np.ceil(len(sampled_y) * 0.01)))
        top_capture = int(sampled_y[ranked[:top_count]].sum())
        metrics = {
            "average_precision": float(average_precision_score(sampled_y, sampled_scores)),
            "precision": precision,
            "recall": recall,
            "estimated_operating_cost": (
                false_positives * false_positive_cost + false_negatives * false_negative_cost
            ),
            "precision_at_1_0pct": top_capture / top_count,
            "recall_at_1_0pct": top_capture / max(positive_count, 1),
        }
        for name in metric_names:
            samples[name][replicate] = float(metrics[name])

    point = evaluate_scores(y, values, threshold, false_positive_cost, false_negative_cost)
    alpha = (1.0 - confidence_level) / 2.0
    intervals: dict[str, dict[str, float | int | bool | str | dict[str, int]]] = {}
    for name, observations in samples.items():
        lower, upper = np.quantile(observations, [alpha, 1.0 - alpha])
        interval: dict[str, float | int | bool | str | dict[str, int]] = {
            "estimate": float(point[name]),
            "lower": float(lower),
            "upper": float(upper),
            "replicates": int(n_bootstrap),
            "confidence_level": float(confidence_level),
            "resampling_unit": "entity_cluster" if entity_clusters is not None else "row",
        }
        if entity_clusters is not None:
            interval["entity_clusters"] = len(entity_clusters)
            interval["cluster_strata"] = cluster_strata
            interval["conditional_on_cluster_class_composition"] = True
        else:
            interval["conditional_on_test_class_counts"] = True
        intervals[name] = interval
    return intervals



def time_block_bootstrap_metric_intervals(
    y_true,
    scores,
    threshold: float,
    time_groups,
    false_positive_cost: float = 5.0,
    false_negative_cost: float = 500.0,
    *,
    n_bootstrap: int = 200,
    random_state: int = 42,
    confidence_level: float = 0.95,
    block_size: int | None = None,
    min_class_count: int = 5,
) -> dict:
    """Estimate fixed-model test-metric uncertainty by resampling contiguous time blocks.

    Rows sharing a timestamp are kept together. Blocks consist of consecutive
    distinct timestamp groups and are sampled with replacement. Class prevalence
    is allowed to vary; this is deliberately not a class-stratified bootstrap.
    The fitted model and validation-selected threshold remain fixed.

    The intervals are conditional on this test window. They do not include
    model-refit, threshold-selection, between-fold or entity-cluster uncertainty.
    """
    y = np.asarray(y_true, dtype=int)
    values = np.asarray(scores, dtype=float)
    times = pd.Series(time_groups).reset_index(drop=True)
    if y.ndim != 1 or values.ndim != 1 or len(y) != len(values) or len(y) == 0:
        raise ValueError("y_true and scores must be one-dimensional arrays of equal, non-zero length.")
    if times.ndim != 1 or len(times) != len(y):
        raise ValueError("time_groups must be a one-dimensional array matching y_true.")
    if times.isna().any():
        raise ValueError("time_groups must not contain missing values.")
    if not np.isfinite(values).all():
        raise ValueError("Scores must be finite.")
    if not set(np.unique(y)).issubset({0, 1}) or len(np.unique(y)) != 2:
        raise ValueError("Bootstrap requires both binary classes 0 and 1.")
    if isinstance(n_bootstrap, bool) or not isinstance(n_bootstrap, (int, np.integer)) or n_bootstrap < 30:
        raise ValueError("n_bootstrap must be an integer of at least 30.")
    if isinstance(min_class_count, bool) or not isinstance(min_class_count, int) or min_class_count < 1:
        raise ValueError("min_class_count must be a positive integer.")
    if not np.isfinite(threshold):
        raise ValueError("threshold must be finite.")
    if (
        not np.isfinite(false_positive_cost)
        or not np.isfinite(false_negative_cost)
        or false_positive_cost < 0
        or false_negative_cost < 0
    ):
        raise ValueError("Misclassification costs must be finite and non-negative.")
    if not np.isfinite(confidence_level) or not 0 < confidence_level < 1:
        raise ValueError("confidence_level must be between 0 and 1.")

    try:
        order = times.sort_values(kind="mergesort").index.to_numpy(dtype=int)
    except (TypeError, ValueError) as exc:
        raise ValueError("time_groups must be chronologically sortable.") from exc
    sorted_times = times.iloc[order].reset_index(drop=True)
    group_codes, unique_times = pd.factorize(sorted_times, sort=False)
    group_count = int(len(unique_times))
    if group_count < 10:
        return {
            "status": "insufficient_timestamp_groups",
            "method": "moving_block_bootstrap_timestamp_groups",
            "timestamp_group_count": group_count,
            "minimum_timestamp_groups": 10,
            "intervals": {},
        }

    if block_size is None:
        selected_block_size = max(2, int(np.ceil(group_count ** (1.0 / 3.0))))
        block_size_policy = "ceil_cube_root_timestamp_groups"
    else:
        if isinstance(block_size, bool) or not isinstance(block_size, (int, np.integer)) or block_size < 1:
            raise ValueError("block_size must be a positive integer or None.")
        if block_size > group_count:
            raise ValueError("block_size cannot exceed the number of timestamp groups.")
        selected_block_size = int(block_size)
        block_size_policy = "user_supplied_timestamp_groups"

    row_groups = [
        order[np.flatnonzero(group_codes == group_index)]
        for group_index in range(group_count)
    ]
    number_of_blocks = int(np.ceil(group_count / selected_block_size))
    rng = np.random.default_rng(random_state)
    metric_names = (
        "average_precision",
        "roc_auc",
        "precision",
        "recall",
        "f1",
        "alert_rate",
        "fraud_rate",
        "estimated_operating_cost_per_1000_rows",
    )
    samples: dict[str, list[float]] = {name: [] for name in metric_names}
    invalid_reasons = {
        "insufficient_class_support": 0,
        "metric_evaluation_error": 0,
    }
    sampled_row_counts: list[int] = []

    for _ in range(int(n_bootstrap)):
        starts = rng.integers(
            0,
            group_count - selected_block_size + 1,
            size=number_of_blocks,
        )
        selected_groups = np.concatenate(
            [
                np.arange(start, start + selected_block_size, dtype=int)
                for start in starts
            ]
        )[:group_count]
        sampled_indices = np.concatenate([row_groups[index] for index in selected_groups])
        sampled_y = y[sampled_indices]
        positive_count = int(np.sum(sampled_y == 1))
        negative_count = int(np.sum(sampled_y == 0))
        if positive_count < min_class_count or negative_count < min_class_count:
            invalid_reasons["insufficient_class_support"] += 1
            continue
        try:
            metrics = evaluate_scores(
                sampled_y,
                values[sampled_indices],
                threshold,
                false_positive_cost,
                false_negative_cost,
            )
        except (ValueError, FloatingPointError):
            invalid_reasons["metric_evaluation_error"] += 1
            continue
        row_count = int(len(sampled_indices))
        replicate_values = {}
        for name in metric_names:
            if name == "estimated_operating_cost_per_1000_rows":
                metric_value = float(metrics["estimated_operating_cost"]) / row_count * 1000.0
            else:
                metric_value = float(metrics[name])
            replicate_values[name] = metric_value
        if not all(np.isfinite(value) for value in replicate_values.values()):
            invalid_reasons["metric_evaluation_error"] += 1
            continue
        sampled_row_counts.append(row_count)
        for name, metric_value in replicate_values.items():
            samples[name].append(metric_value)

    valid_replicates = min((len(values) for values in samples.values()), default=0)
    minimum_valid = int(np.ceil(int(n_bootstrap) * 0.80))
    result = {
        "status": "available" if valid_replicates >= minimum_valid else "insufficient_valid_replicates",
        "method": "moving_block_bootstrap_timestamp_groups",
        "resampling_unit": "contiguous_timestamp_group_blocks",
        "timestamp_group_count": group_count,
        "time_block_size": selected_block_size,
        "time_block_size_policy": block_size_policy,
        "requested_replicates": int(n_bootstrap),
        "valid_replicates": int(valid_replicates),
        "invalid_replicates": int(n_bootstrap) - int(valid_replicates),
        "minimum_valid_replicates": minimum_valid,
        "minimum_class_count_per_replicate": int(min_class_count),
        "invalid_reasons": invalid_reasons,
        "confidence_level": float(confidence_level),
        "conditional_on_test_window": True,
        "model_and_threshold_fixed": True,
        "class_prevalence_conditioned": False,
        "accounts_for_entity_cluster_dependence": False,
        "mean_bootstrap_sample_rows": (
            float(np.mean(sampled_row_counts)) if sampled_row_counts else None
        ),
        "intervals": {},
    }
    if valid_replicates < minimum_valid:
        return result

    point = evaluate_scores(y, values, threshold, false_positive_cost, false_negative_cost)
    alpha = (1.0 - confidence_level) / 2.0
    intervals = {}
    for name in metric_names:
        observations = np.asarray(samples[name], dtype=float)
        if name == "estimated_operating_cost_per_1000_rows":
            estimate = float(point["estimated_operating_cost"]) / len(y) * 1000.0
        else:
            estimate = float(point[name])
        lower, upper = np.quantile(observations, [alpha, 1.0 - alpha])
        intervals[name] = {
            "estimate": estimate,
            "lower": float(lower),
            "upper": float(upper),
            "valid_replicates": int(len(observations)),
            "confidence_level": float(confidence_level),
        }
    result["intervals"] = intervals
    return result


def choose_cost_threshold(
    y_true,
    scores,
    false_positive_cost: float = 5.0,
    false_negative_cost: float = 500.0,
    review_capacity: int | None = None,
) -> tuple[float, dict[str, float | int]]:
    """Select a minimum-cost threshold in O(n log n), using validation data only."""
    if false_positive_cost < 0 or false_negative_cost < 0:
        raise ValueError("Misclassification costs must be non-negative.")
    y = np.asarray(y_true, dtype=int)
    values = np.asarray(scores, dtype=float)
    if len(y) != len(values) or len(y) == 0:
        raise ValueError("y_true and scores must have equal, non-zero length.")
    if not np.isfinite(values).all():
        raise ValueError("Scores must be finite.")
    if not set(np.unique(y)).issubset({0, 1}) or len(np.unique(y)) != 2:
        raise ValueError("y_true must contain both binary classes 0 and 1.")

    order = np.argsort(values)[::-1]
    sorted_scores = values[order]
    sorted_labels = y[order]
    group_ends = np.r_[np.flatnonzero(np.diff(sorted_scores)) + 1, len(sorted_scores)]
    cumulative_tp = np.cumsum(sorted_labels)[group_ends - 1]
    cumulative_alerts = group_ends
    cumulative_fp = cumulative_alerts - cumulative_tp

    # The first candidate predicts no positives; remaining candidates predict all rows
    # whose score is greater than or equal to the candidate threshold.
    thresholds = np.r_[np.nextafter(sorted_scores[0], np.inf), sorted_scores[group_ends - 1]]
    true_positives = np.r_[0, cumulative_tp]
    false_positives = np.r_[0, cumulative_fp]
    false_negatives = int(y.sum()) - true_positives
    alerts = true_positives + false_positives
    costs = false_positives * false_positive_cost + false_negatives * false_negative_cost

    eligible = np.ones(len(thresholds), dtype=bool)
    if review_capacity is not None:
        if review_capacity < 0:
            raise ValueError("review_capacity must be non-negative.")
        eligible &= alerts <= review_capacity
    candidate_indices = np.flatnonzero(eligible)
    if len(candidate_indices) == 0:
        raise ValueError("No threshold satisfies the configured review capacity.")
    best_cost = np.min(costs[candidate_indices])
    best = candidate_indices[costs[candidate_indices] == best_cost]
    # Prefer higher recall when estimated costs tie, then the higher threshold.
    best_recall = true_positives[best] / max(int(y.sum()), 1)
    best = best[best_recall == np.max(best_recall)]
    best_index = best[np.argmax(thresholds[best])]
    threshold = float(thresholds[best_index])
    metrics = evaluate_scores(
        y,
        values,
        threshold,
        false_positive_cost,
        false_negative_cost,
    )
    return threshold, metrics


def evaluate_calibration(y_true, probabilities, *, n_bins: int = 10) -> dict:
    """Report proper scoring rules and equal-width reliability-bin diagnostics."""
    y = np.asarray(y_true, dtype=int)
    values = np.asarray(probabilities, dtype=float)
    if y.ndim != 1 or values.ndim != 1 or len(y) != len(values) or len(y) == 0:
        raise ValueError("Calibration labels and probabilities must be equal-length non-empty vectors.")
    if not np.isin(y, [0, 1]).all() or len(np.unique(y)) != 2:
        raise ValueError("Calibration evaluation requires both binary classes 0 and 1.")
    if not np.isfinite(values).all() or np.any(values < 0.0) or np.any(values > 1.0):
        raise ValueError("Calibration probabilities must be finite and within [0, 1].")
    if not isinstance(n_bins, int) or n_bins < 2 or n_bins > 100:
        raise ValueError("n_bins must be an integer between 2 and 100.")

    edges = np.linspace(0.0, 1.0, n_bins + 1)
    assignments = np.clip(np.searchsorted(edges, values, side="right") - 1, 0, n_bins - 1)
    bins = []
    weighted_error = 0.0
    maximum_error = 0.0
    for index in range(n_bins):
        selected = assignments == index
        count = int(selected.sum())
        if count == 0:
            continue
        mean_probability = float(values[selected].mean())
        observed_rate = float(y[selected].mean())
        absolute_error = abs(mean_probability - observed_rate)
        weighted_error += count / len(y) * absolute_error
        maximum_error = max(maximum_error, absolute_error)
        bins.append({
            "lower": float(edges[index]),
            "upper": float(edges[index + 1]),
            "count": count,
            "mean_probability": mean_probability,
            "observed_rate": observed_rate,
        })
    return {
        "brier_score": float(brier_score_loss(y, values)),
        "log_loss": float(log_loss(y, values, labels=[0, 1])),
        "expected_calibration_error": float(weighted_error),
        "max_calibration_error": float(maximum_error),
        "class_prevalence": float(y.mean()),
        "n_bins": int(n_bins),
        "calibration_bins": bins,
    }

def joint_time_entity_bootstrap_metric_intervals(
    y_true,
    scores,
    threshold: float,
    time_groups,
    entity_groups,
    false_positive_cost: float = 5.0,
    false_negative_cost: float = 500.0,
    *,
    n_bootstrap: int = 200,
    random_state: int = 42,
    confidence_level: float = 0.95,
    block_size: int | None = None,
    min_class_count: int = 5,
) -> dict:
    """Estimate fixed-model uncertainty with crossed time-block/entity weights.

    Each replicate independently samples moving blocks of consecutive timestamp
    groups and whole entity clusters with replacement. A row receives the product
    of its timestamp-group and entity-cluster multiplicities. This is a
    pigeonhole-style product-weight bootstrap with temporal blocks as one
    resampling dimension.

    The estimator conditions on the held-out window, fitted model and selected
    threshold. Its percentile intervals are diagnostic approximations, not a
    guarantee of nominal coverage under arbitrary dependence or regime change.
    """
    y = np.asarray(y_true, dtype=int)
    values = np.asarray(scores, dtype=float)
    times = pd.Series(time_groups).reset_index(drop=True)
    entities = pd.Series(entity_groups).reset_index(drop=True)
    if (
        y.ndim != 1
        or values.ndim != 1
        or len(y) != len(values)
        or len(y) == 0
    ):
        raise ValueError("y_true and scores must be one-dimensional arrays of equal, non-zero length.")
    if times.ndim != 1 or entities.ndim != 1 or len(times) != len(y) or len(entities) != len(y):
        raise ValueError("time_groups and entity_groups must be one-dimensional arrays matching y_true.")
    if times.isna().any():
        raise ValueError("time_groups must not contain missing values.")
    if entities.isna().any():
        raise ValueError("entity_groups must not contain missing values.")
    if not np.isfinite(values).all():
        raise ValueError("Scores must be finite.")
    if not set(np.unique(y)).issubset({0, 1}) or len(np.unique(y)) != 2:
        raise ValueError("Bootstrap requires both binary classes 0 and 1.")
    if (
        isinstance(n_bootstrap, bool)
        or not isinstance(n_bootstrap, (int, np.integer))
        or n_bootstrap < 30
    ):
        raise ValueError("n_bootstrap must be an integer of at least 30.")
    if (
        isinstance(min_class_count, bool)
        or not isinstance(min_class_count, int)
        or min_class_count < 1
    ):
        raise ValueError("min_class_count must be a positive integer.")
    if not np.isfinite(threshold):
        raise ValueError("threshold must be finite.")
    if (
        not np.isfinite(false_positive_cost)
        or not np.isfinite(false_negative_cost)
        or false_positive_cost < 0
        or false_negative_cost < 0
    ):
        raise ValueError("Misclassification costs must be finite and non-negative.")
    if not np.isfinite(confidence_level) or not 0 < confidence_level < 1:
        raise ValueError("confidence_level must be between 0 and 1.")

    try:
        order = times.sort_values(kind="mergesort").index.to_numpy(dtype=int)
    except (TypeError, ValueError) as exc:
        raise ValueError("time_groups must be chronologically sortable.") from exc
    sorted_times = times.iloc[order].reset_index(drop=True)
    sorted_time_codes, unique_times = pd.factorize(sorted_times, sort=False)
    time_group_count = int(len(unique_times))
    time_group_codes = np.empty(len(y), dtype=int)
    time_group_codes[order] = sorted_time_codes

    entity_lookup: dict[tuple[str, object], int] = {}
    entity_codes = np.empty(len(y), dtype=int)
    for row_index, raw_value in enumerate(entities.to_numpy(dtype=object)):
        value = raw_value.item() if isinstance(raw_value, np.generic) else raw_value
        if isinstance(value, bool) or value is None:
            raise ValueError("Entity IDs must be non-empty strings or finite numeric values.")
        if isinstance(value, str):
            if not value.strip():
                raise ValueError("Entity IDs must be non-empty strings or finite numeric values.")
        elif isinstance(value, (int, float)):
            if not np.isfinite(value):
                raise ValueError("Entity IDs must be non-empty strings or finite numeric values.")
        else:
            raise ValueError("Entity IDs must be non-empty strings or finite numeric values.")
        key = (type(value).__name__, value)
        if key not in entity_lookup:
            entity_lookup[key] = len(entity_lookup)
        entity_codes[row_index] = entity_lookup[key]
    entity_count = int(len(entity_lookup))

    method = "crossed_moving_time_block_entity_cluster_product_weight_bootstrap"
    if time_group_count < 10:
        return {
            "status": "insufficient_timestamp_groups",
            "method": method,
            "timestamp_group_count": time_group_count,
            "minimum_timestamp_groups": 10,
            "entity_count": entity_count,
            "intervals": {},
        }
    if entity_count < 10:
        return {
            "status": "insufficient_entities",
            "method": method,
            "timestamp_group_count": time_group_count,
            "entity_count": entity_count,
            "minimum_entities": 10,
            "intervals": {},
        }

    if block_size is None:
        selected_block_size = max(2, int(np.ceil(time_group_count ** (1.0 / 3.0))))
        block_size_policy = "ceil_cube_root_timestamp_groups"
    else:
        if (
            isinstance(block_size, bool)
            or not isinstance(block_size, (int, np.integer))
            or block_size < 1
        ):
            raise ValueError("block_size must be a positive integer or None.")
        if block_size > time_group_count:
            raise ValueError("block_size cannot exceed the number of timestamp groups.")
        selected_block_size = int(block_size)
        block_size_policy = "user_supplied_timestamp_groups"

    number_of_blocks = int(np.ceil(time_group_count / selected_block_size))
    entity_row_count = entity_count
    rng = np.random.default_rng(random_state)
    metric_names = (
        "average_precision",
        "roc_auc",
        "precision",
        "recall",
        "f1",
        "alert_rate",
        "fraud_rate",
        "estimated_operating_cost_per_1000_rows",
    )
    samples: dict[str, list[float]] = {name: [] for name in metric_names}
    invalid_reasons = {
        "insufficient_class_support": 0,
        "empty_joint_resample": 0,
        "metric_evaluation_error": 0,
    }
    sampled_row_counts: list[int] = []
    sampled_timestamp_group_counts: list[int] = []
    sampled_entity_counts: list[int] = []

    for _ in range(int(n_bootstrap)):
        starts = rng.integers(
            0,
            time_group_count - selected_block_size + 1,
            size=number_of_blocks,
        )
        sampled_time_groups = np.concatenate(
            [
                np.arange(start, start + selected_block_size, dtype=int)
                for start in starts
            ]
        )[:time_group_count]
        time_multiplicity = np.bincount(
            sampled_time_groups,
            minlength=time_group_count,
        )
        sampled_entities = rng.integers(0, entity_row_count, size=entity_row_count)
        entity_multiplicity = np.bincount(
            sampled_entities,
            minlength=entity_row_count,
        )
        row_weights = (
            time_multiplicity[time_group_codes] * entity_multiplicity[entity_codes]
        ).astype(np.int64, copy=False)
        total_weight = int(row_weights.sum())
        if total_weight <= 0:
            invalid_reasons["empty_joint_resample"] += 1
            continue

        predicted = values >= threshold
        positive_count = int(row_weights[y == 1].sum())
        negative_count = int(row_weights[y == 0].sum())
        if positive_count < min_class_count or negative_count < min_class_count:
            invalid_reasons["insufficient_class_support"] += 1
            continue

        true_positives = float(row_weights[(y == 1) & predicted].sum())
        false_positives = float(row_weights[(y == 0) & predicted].sum())
        false_negatives = float(row_weights[(y == 1) & ~predicted].sum())
        operating_cost = (
            false_positives * false_positive_cost
            + false_negatives * false_negative_cost
        )
        try:
            replicate_values = {
                "average_precision": float(
                    average_precision_score(y, values, sample_weight=row_weights)
                ),
                "roc_auc": float(roc_auc_score(y, values, sample_weight=row_weights)),
                "precision": float(
                    precision_score(
                        y,
                        predicted,
                        sample_weight=row_weights,
                        zero_division=0,
                    )
                ),
                "recall": float(
                    recall_score(
                        y,
                        predicted,
                        sample_weight=row_weights,
                        zero_division=0,
                    )
                ),
                "f1": float(
                    f1_score(
                        y,
                        predicted,
                        sample_weight=row_weights,
                        zero_division=0,
                    )
                ),
                "alert_rate": float(row_weights[predicted].sum() / total_weight),
                "fraud_rate": float(positive_count / total_weight),
                "estimated_operating_cost_per_1000_rows": float(
                    operating_cost / total_weight * 1000.0
                ),
            }
        except (ValueError, FloatingPointError):
            invalid_reasons["metric_evaluation_error"] += 1
            continue
        if not all(np.isfinite(value) for value in replicate_values.values()):
            invalid_reasons["metric_evaluation_error"] += 1
            continue

        samples_rows = total_weight
        sampled_row_counts.append(samples_rows)
        sampled_timestamp_group_counts.append(int(np.count_nonzero(time_multiplicity)))
        sampled_entity_counts.append(int(np.count_nonzero(entity_multiplicity)))
        for name, metric_value in replicate_values.items():
            samples[name].append(metric_value)

    valid_replicates = min((len(observations) for observations in samples.values()), default=0)
    minimum_valid = int(np.ceil(int(n_bootstrap) * 0.80))
    result = {
        "status": "available" if valid_replicates >= minimum_valid else "insufficient_valid_replicates",
        "method": method,
        "resampling_unit": "time_block_x_entity_cluster_product_weights",
        "joint_resampling_scheme": (
            "Independently resample contiguous timestamp-group blocks and whole entity clusters; "
            "each row receives the product of its two multiplicities."
        ),
        "row_weight_definition": "time_group_multiplicity * entity_cluster_multiplicity",
        "timestamp_group_count": time_group_count,
        "entity_count": entity_count,
        "time_block_size": selected_block_size,
        "time_block_size_policy": block_size_policy,
        "requested_replicates": int(n_bootstrap),
        "valid_replicates": int(valid_replicates),
        "invalid_replicates": int(n_bootstrap) - int(valid_replicates),
        "minimum_valid_replicates": minimum_valid,
        "minimum_class_count_per_replicate": int(min_class_count),
        "invalid_reasons": invalid_reasons,
        "confidence_level": float(confidence_level),
        "conditional_on_test_window": True,
        "model_and_threshold_fixed": True,
        "class_prevalence_conditioned": False,
        "accounts_for_time_block_dependence": True,
        "accounts_for_entity_cluster_dependence": True,
        "train_test_entity_disjointness_checked": False,
        "mean_bootstrap_sample_rows": (
            float(np.mean(sampled_row_counts)) if sampled_row_counts else None
        ),
        "mean_bootstrap_timestamp_groups": (
            float(np.mean(sampled_timestamp_group_counts))
            if sampled_timestamp_group_counts
            else None
        ),
        "mean_bootstrap_entities": (
            float(np.mean(sampled_entity_counts)) if sampled_entity_counts else None
        ),
        "intervals": {},
    }
    if valid_replicates < minimum_valid:
        return result

    point = evaluate_scores(y, values, threshold, false_positive_cost, false_negative_cost)
    alpha = (1.0 - confidence_level) / 2.0
    for name in metric_names:
        observations = np.asarray(samples[name], dtype=float)
        if name == "estimated_operating_cost_per_1000_rows":
            estimate = float(point["estimated_operating_cost"]) / len(y) * 1000.0
        else:
            estimate = float(point[name])
        lower, upper = np.quantile(observations, [alpha, 1.0 - alpha])
        result["intervals"][name] = {
            "estimate": estimate,
            "lower": float(lower),
            "upper": float(upper),
            "valid_replicates": int(len(observations)),
            "confidence_level": float(confidence_level),
        }
    return result

