"""Rare-event metrics, threshold selection, and operating-cost evaluation."""

from __future__ import annotations

import numpy as np
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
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
    pred = (values >= threshold).astype(int)
    tn, fp, fn, tp = _confusion(y, pred)
    total_cost = fp * false_positive_cost + fn * false_negative_cost
    ordered = np.argsort(values, kind="mergesort")[::-1]
    topk_metrics: dict[str, float] = {}
    for fraction in (0.001, 0.0025, 0.005, 0.01, 0.02):
        count = max(1, int(np.ceil(len(y) * fraction)))
        selected = ordered[:count]
        capture = int(y[selected].sum())
        key = str(fraction * 100).replace(".", "_")
        topk_metrics[f"precision_at_{key}pct"] = float(capture / count)
        topk_metrics[f"recall_at_{key}pct"] = float(capture / max(int(y.sum()), 1))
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
    if not set(np.unique(y)).issubset({0, 1}):
        raise ValueError("y_true must contain binary labels 0 and 1.")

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
