"""Delayed-label champion/challenger evaluation over tenant-scoped matured cohorts."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta

import numpy as np
from sqlalchemy import select

from fraudlens.storage import (
    ModelDeployment,
    ModelShadowAssignment,
    ModelShadowPrediction,
    TransactionEvent,
    TransactionLabelEvent,
    tenant_session,
)

MAX_COHORT_EVENTS = 20_000
DEFAULT_MINIMUM_LABELS = 500
MINIMUM_CLASS_COUNT = 25


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    return float(np.percentile(np.asarray(values, dtype=float), percentile))


def _metrics(records: list[dict]) -> dict:
    """Calculate honest rare-event metrics; Brier/log-loss require calibrated probabilities."""
    if not records:
        return {
            "labeled_count": 0,
            "positive_count": 0,
            "negative_count": 0,
            "average_precision": None,
            "roc_auc": None,
            "precision_at_threshold": None,
            "recall_at_threshold": None,
            "f1_at_threshold": None,
            "brier_score": None,
            "log_loss": None,
            "calibration_metrics_available": False,
        }

    labels = np.asarray([int(item["label"]) for item in records], dtype=int)
    scores = np.asarray([float(item["score"]) for item in records], dtype=float)
    thresholds = [item.get("threshold") for item in records]
    threshold = (
        float(thresholds[0])
        if thresholds and thresholds[0] is not None
        and all(value is not None and float(value) == float(thresholds[0]) for value in thresholds)
        else None
    )

    from sklearn.metrics import (
        average_precision_score,
        f1_score,
        log_loss,
        precision_score,
        recall_score,
        roc_auc_score,
    )

    positive = int(labels.sum())
    negative = int(len(labels) - positive)
    average_precision = (
        float(average_precision_score(labels, scores))
        if positive
        else None
    )
    roc_auc = (
        float(roc_auc_score(labels, scores))
        if positive and negative
        else None
    )
    precision = recall = f1 = None
    if threshold is not None:
        predictions = (scores >= threshold).astype(int)
        precision = float(precision_score(labels, predictions, zero_division=0))
        recall = float(recall_score(labels, predictions, zero_division=0))
        f1 = float(f1_score(labels, predictions, zero_division=0))

    calibrated = all(
        item["score_kind"] == "calibrated_fraud_probability"
        and 0.0 <= float(item["score"]) <= 1.0
        for item in records
    )
    brier = logloss = None
    if calibrated:
        clipped = np.clip(scores, 1e-7, 1.0 - 1e-7)
        brier = float(np.mean((clipped - labels) ** 2))
        logloss = float(log_loss(labels, clipped, labels=[0, 1]))

    delays = [float(item["label_delay_hours"]) for item in records]
    return {
        "labeled_count": int(len(records)),
        "positive_count": positive,
        "negative_count": negative,
        "average_precision": average_precision,
        "roc_auc": roc_auc,
        "precision_at_threshold": precision,
        "recall_at_threshold": recall,
        "f1_at_threshold": f1,
        "decision_threshold": threshold,
        "brier_score": brier,
        "log_loss": logloss,
        "calibration_metrics_available": calibrated,
        "label_delay_hours_p50": _percentile(delays, 50),
        "label_delay_hours_p95": _percentile(delays, 95),
    }


def evaluate_delayed_label_performance(
    session_factory,
    *,
    tenant_id: int,
    environment: str,
    window_days: int = 90,
    maturation_hours: int = 24,
    minimum_labeled_events: int = DEFAULT_MINIMUM_LABELS,
) -> dict:
    """Compare the active champion and assigned challengers on the same matured labels.

    A prediction joins an adjudicated label only after the event has aged past the
    configured maturation interval. The latest label revision is authoritative.
    Results are scoped to the calling tenant and never trigger automatic promotion.
    """
    if not isinstance(tenant_id, int) or tenant_id < 1:
        raise ValueError("A valid tenant ID is required.")
    if environment not in {"development", "testing", "production"}:
        raise ValueError("Unsupported evaluation environment.")
    if not 1 <= window_days <= 365:
        raise ValueError("window_days must be between 1 and 365.")
    if not 0 <= maturation_hours <= 720:
        raise ValueError("maturation_hours must be between 0 and 720.")
    if not 1 <= minimum_labeled_events <= 100_000:
        raise ValueError("minimum_labeled_events must be between 1 and 100000.")

    evaluated_at = datetime.now(UTC)
    now = evaluated_at
    cutoff = now - timedelta(hours=maturation_hours)
    window_start = now - timedelta(days=window_days)

    with tenant_session(session_factory, tenant_id) as session:
        deployment = session.get(ModelDeployment, environment)
        champion_version = deployment.active_model_version_id if deployment else None
        if not champion_version:
            return {
                "status": "NO_ACTIVE_CHAMPION",
                "environment": environment,
                "evaluated_at": evaluated_at.isoformat(),
                "tenant_id": tenant_id,
                "window_start": window_start.isoformat(),
                "matured_through": cutoff.isoformat(),
                "minimum_labeled_events": minimum_labeled_events,
                "champion": None,
                "challengers": [],
                "promotion_policy": {
                    "automatic_promotion": False,
                    "minimum_labeled_events": minimum_labeled_events,
                    "minimum_positive_events": MINIMUM_CLASS_COUNT,
                    "minimum_negative_events": MINIMUM_CLASS_COUNT,
                    "minimum_average_precision_delta": -0.01,
                    "maximum_brier_score_delta": 0.005,
                    "minimum_paired_coverage": 0.95,
                    "require_calibrated_probabilities": True,
                    "maximum_evidence_age_days": 14,
                },
            }

        events = session.scalars(
            select(TransactionEvent)
            .where(
                TransactionEvent.tenant_id == tenant_id,
                TransactionEvent.model_version_id == champion_version,
                TransactionEvent.created_at >= window_start,
                TransactionEvent.created_at <= cutoff,
            )
            .order_by(TransactionEvent.created_at.desc(), TransactionEvent.id.desc())
            .limit(MAX_COHORT_EVENTS + 1)
        ).all()
        truncated = len(events) > MAX_COHORT_EVENTS
        events = events[:MAX_COHORT_EVENTS]
        event_by_id = {event.id: event for event in events}
        event_ids = list(event_by_id)

        latest_labels: dict[int, TransactionLabelEvent] = {}
        if event_ids:
            label_rows = session.scalars(
                select(TransactionLabelEvent)
                .where(
                    TransactionLabelEvent.tenant_id == tenant_id,
                    TransactionLabelEvent.transaction_event_id.in_(event_ids),
                )
                .order_by(
                    TransactionLabelEvent.transaction_event_id.asc(),
                    TransactionLabelEvent.revision.desc(),
                )
            ).all()
            for label in label_rows:
                latest_labels.setdefault(label.transaction_event_id, label)

        shadow_assignments = session.scalars(
            select(ModelShadowAssignment).where(
                ModelShadowAssignment.environment == environment,
                ModelShadowAssignment.active.is_(True),
            ).order_by(ModelShadowAssignment.updated_at.asc())
        ).all()
        active_shadows = [
            item.model_version_id
            for item in shadow_assignments
            if item.model_version_id != champion_version
        ]

        champion_records = []
        champion_event_ids = set()
        for event_id, label in latest_labels.items():
            event = event_by_id.get(event_id)
            if event is None:
                continue
            try:
                score = float(event.model_score)
            except (TypeError, ValueError):
                continue
            if not np.isfinite(score):
                continue
            champion_records.append({
                "event_id": event_id,
                "label": bool(label.label),
                "score": score,
                "score_kind": event.score_kind,
                "threshold": event.decision_threshold,
                "label_delay_hours": max(
                    0.0,
                    (label.created_at - event.created_at).total_seconds() / 3600.0,
                ),
            })
            champion_event_ids.add(event_id)

        champion_metrics = _metrics(champion_records)
        champion_labeled_count = len(champion_records)
        champion_pending = len(events) - champion_labeled_count
        challenger_results = []

        for shadow_version in active_shadows[:5]:
            prediction_rows = session.scalars(
                select(ModelShadowPrediction).where(
                    ModelShadowPrediction.tenant_id == tenant_id,
                    ModelShadowPrediction.transaction_event_id.in_(event_ids or [-1]),
                    ModelShadowPrediction.model_version_id == shadow_version,
                )
            ).all()
            predictions = {row.transaction_event_id: row for row in prediction_rows}
            scored_predictions = [
                row for row in prediction_rows if row.prediction_status == "SCORED"
            ]
            error_predictions = [
                row for row in prediction_rows if row.prediction_status == "ERROR"
            ]
            pair_records = []
            for event_id, label in latest_labels.items():
                event = event_by_id.get(event_id)
                prediction = predictions.get(event_id)
                if (
                    event is None
                    or prediction is None
                    or prediction.prediction_status != "SCORED"
                    or event_id not in champion_event_ids
                    or prediction.model_score is None
                ):
                    continue
                score = float(prediction.model_score)
                if not np.isfinite(score):
                    continue
                pair_records.append({
                    "event_id": event_id,
                    "label_event_id": label.id,
                    "label": bool(label.label),
                    "score": score,
                    "score_kind": prediction.score_kind,
                    "threshold": prediction.decision_threshold,
                    "shadow_prediction_id": prediction.id,
                    "label_delay_hours": max(
                        0.0,
                        (label.created_at - event.created_at).total_seconds() / 3600.0,
                    ),
                })

            candidate_metrics = _metrics(pair_records)
            paired_event_ids = {item["event_id"] for item in pair_records}
            pair_champion = _metrics([
                record for record in champion_records
                if record["event_id"] in paired_event_ids
            ])
            paired_coverage = (
                len(pair_records) / champion_labeled_count
                if champion_labeled_count
                else 0.0
            )
            cohort_payload = {
                "tenant_id": tenant_id,
                "environment": environment,
                "champion_model_version": champion_version,
                "challenger_model_version": shadow_version,
                "pairs": sorted(
                    (
                        item["event_id"],
                        item["label_event_id"],
                        item["shadow_prediction_id"],
                    )
                    for item in pair_records
                ),
            }
            cohort_sha256 = hashlib.sha256(
                json.dumps(cohort_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            ap_delta = None
            if (
                candidate_metrics["average_precision"] is not None
                and pair_champion["average_precision"] is not None
            ):
                ap_delta = candidate_metrics["average_precision"] - pair_champion["average_precision"]
            brier_delta = None
            if (
                candidate_metrics["brier_score"] is not None
                and pair_champion["brier_score"] is not None
            ):
                brier_delta = candidate_metrics["brier_score"] - pair_champion["brier_score"]

            enough_samples = (
                candidate_metrics["labeled_count"] >= minimum_labeled_events
                and candidate_metrics["positive_count"] >= MINIMUM_CLASS_COUNT
                and candidate_metrics["negative_count"] >= MINIMUM_CLASS_COUNT
            )
            calibrated_pair = (
                candidate_metrics["calibration_metrics_available"]
                and pair_champion["calibration_metrics_available"]
                and brier_delta is not None
            )
            eligible = (
                enough_samples
                and not truncated
                and paired_coverage >= 0.95
                and calibrated_pair
                and ap_delta is not None
                and ap_delta >= -0.01
                and brier_delta <= 0.005
            )
            challenger_results.append({
                "model_version": shadow_version,
                "prediction_count": len(prediction_rows),
                "scored_prediction_count": len(scored_predictions),
                "shadow_error_count": len(error_predictions),
                "unscored_matured_count": max(0, len(events) - len(prediction_rows)),
                "pairwise_comparison": {
                    "champion": pair_champion,
                    "challenger": candidate_metrics,
                    "average_precision_delta": ap_delta,
                    "brier_score_delta": brier_delta,
                    "shared_labeled_event_count": candidate_metrics["labeled_count"],
                    "paired_coverage": paired_coverage,
                    "cohort_sha256": cohort_sha256,
                },
                "promotion_gate": (
                    "COHORT_TRUNCATED" if truncated
                    else "INSUFFICIENT_EVIDENCE" if not enough_samples
                    else "INCOMPLETE_PAIRED_COVERAGE" if paired_coverage < 0.95
                    else "CALIBRATION_NOT_AVAILABLE" if not calibrated_pair
                    else "ELIGIBLE_FOR_HUMAN_REVIEW" if eligible
                    else "NOT_ELIGIBLE"
                ),
            })

        return {
            "status": "OK",
            "environment": environment,
            "evaluated_at": evaluated_at.isoformat(),
            "tenant_id": tenant_id,
            "champion_model_version": champion_version,
            "window_start": window_start.isoformat(),
            "matured_through": cutoff.isoformat(),
            "window_days": window_days,
            "maturation_hours": maturation_hours,
            "cohort_truncated": truncated,
            "cohort_event_count": len(events),
            "champion": {
                "model_version": champion_version,
                "labeled_count": champion_labeled_count,
                "pending_label_count": max(0, champion_pending),
                "metrics": champion_metrics,
            },
            "challengers": challenger_results,
            "promotion_policy": {
                "automatic_promotion": False,
                "minimum_labeled_events": minimum_labeled_events,
                "minimum_positive_events": MINIMUM_CLASS_COUNT,
                "minimum_negative_events": MINIMUM_CLASS_COUNT,
                "minimum_average_precision_delta": -0.01,
                "maximum_brier_score_delta": 0.005,
                "minimum_paired_coverage": 0.95,
                "require_calibrated_probabilities": True,
                "maximum_evidence_age_days": 14,
                "comparison": "Same matured, latest-revision labelled events for champion and challenger.",
            },
        }
