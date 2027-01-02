"""Delayed-label champion/challenger evaluation over tenant-scoped matured cohorts."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import numpy as np
import pandas as pd
from sqlalchemy import select

from fraudlens.data.sensitive import prohibited_sensitive_columns
from fraudlens.storage import (
    ModelDeployment,
    ModelMonitoringAlert,
    ModelMonitoringAlertEvent,
    ModelMonitoringNotification,
    ModelMonitoringRun,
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


MAX_DRIFT_EVENTS = MAX_COHORT_EVENTS
DEFAULT_DRIFT_COHORT_COUNT = 8
DEFAULT_DRIFT_COHORT_DAYS = 7
DEFAULT_DRIFT_BASELINE_COHORTS = 3
DEFAULT_DRIFT_MINIMUM_LABELS = 100
DEFAULT_DRIFT_MINIMUM_CLASS_COUNT = 10
DRIFT_MINIMUM_LABEL_COVERAGE = 0.80
DRIFT_AP_DROP_THRESHOLD = 0.05
DRIFT_BRIER_INCREASE_THRESHOLD = 0.02
DRIFT_PREVALENCE_RATIO_BOUNDS = (0.5, 2.0)
DEFAULT_DRIFT_MINIMUM_FEATURE_EVENTS = 100
MAX_MONITORING_FEATURE_COLUMNS = 256
FEATURE_DRIFT_WATCH_THRESHOLD = 0.10
FEATURE_DRIFT_THRESHOLD = 0.25
FEATURE_MISSINGNESS_DELTA_THRESHOLD = 0.05


def _feature_population_frame(events: list[TransactionEvent]) -> dict:
    """Build a numeric, privacy-minimized frame from immutable scored feature payloads."""
    if not events:
        return {"status": "NO_EVENTS", "frame": None, "feature_columns": []}

    payloads = [event.payload if isinstance(event.payload, dict) else None for event in events]
    if any(not isinstance(payload, dict) or not payload for payload in payloads):
        return {"status": "FEATURE_PAYLOAD_UNAVAILABLE", "frame": None, "feature_columns": []}

    key_sets = [frozenset(payload) for payload in payloads]
    if any(keys != key_sets[0] for keys in key_sets[1:]):
        return {"status": "FEATURE_SCHEMA_MISMATCH", "frame": None, "feature_columns": []}

    feature_columns = sorted(key_sets[0])
    if len(feature_columns) > MAX_MONITORING_FEATURE_COLUMNS:
        return {
            "status": "FEATURE_COUNT_EXCEEDED",
            "frame": None,
            "feature_columns": [],
        }
    if prohibited_sensitive_columns(feature_columns):
        return {
            "status": "PROHIBITED_FEATURE_NAMES",
            "frame": None,
            "feature_columns": [],
        }

    rows = []
    for payload in payloads:
        row = {}
        for column in feature_columns:
            try:
                value = float(payload[column])
            except (TypeError, ValueError, OverflowError):
                value = float("nan")
            row[column] = value if np.isfinite(value) else float("nan")
        rows.append(row)

    frame = pd.DataFrame(rows, columns=feature_columns)
    if not feature_columns or not frame.notna().any(axis=None):
        return {
            "status": "NO_COMPARABLE_NUMERIC_FEATURES",
            "frame": None,
            "feature_columns": feature_columns,
        }

    event_payload_digest = hashlib.sha256(
        json.dumps(
            sorted(
                (
                    int(event.id),
                    str(event.schema_version or ""),
                    event.payload,
                )
                for event in events
            ),
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
    ).hexdigest()
    return {
        "status": "OK",
        "frame": frame,
        "feature_columns": feature_columns,
        "source_schema_versions": sorted(
            {str(event.schema_version or "unspecified") for event in events}
        ),
        "event_payload_sha256": event_payload_digest,
    }


def _feature_psi(reference: np.ndarray, current: np.ndarray, bins: int = 10) -> float | None:
    """Population stability index with an explicit new-support result for constants."""
    reference = reference[np.isfinite(reference)]
    current = current[np.isfinite(current)]
    if not len(reference) or not len(current):
        return None

    unique_reference = np.unique(reference)
    if len(unique_reference) == 1:
        center = float(unique_reference[0])
        tolerance = max(abs(center) * 1e-6, 1e-6)
        edges = np.asarray(
            [-np.inf, center - tolerance, center + tolerance, np.inf],
            dtype=float,
        )
    else:
        edges = np.unique(np.quantile(reference, np.linspace(0.0, 1.0, bins + 1)))
        if len(edges) == 2:
            midpoint = float(edges[0] + (edges[1] - edges[0]) / 2.0)
            edges = np.asarray([-np.inf, midpoint, np.inf], dtype=float)
        else:
            edges[0], edges[-1] = -np.inf, np.inf

    reference_counts = np.histogram(reference, bins=edges)[0].astype(float)
    current_counts = np.histogram(current, bins=edges)[0].astype(float)
    bin_count = len(reference_counts)
    if bin_count == 0:
        return None

    # Additive smoothing keeps empty bins finite without hiding material shifts.
    reference_pct = (reference_counts + 0.5) / (len(reference) + 0.5 * bin_count)
    current_pct = (current_counts + 0.5) / (len(current) + 0.5 * bin_count)
    return float(np.sum((current_pct - reference_pct) * np.log(current_pct / reference_pct)))


def _compare_feature_populations(
    reference_events: list[TransactionEvent],
    current_events: list[TransactionEvent],
    *,
    minimum_events: int,
) -> dict:
    """Compare unlabelled baseline/current feature populations without exposing raw values."""
    if len(reference_events) < minimum_events:
        return {
            "status": "INSUFFICIENT_BASELINE_EVENTS",
            "reference_event_count": len(reference_events),
            "current_event_count": len(current_events),
            "features": [],
            "interpretation": "Input drift cannot be estimated with the available baseline event volume.",
        }
    if len(current_events) < minimum_events:
        return {
            "status": "INSUFFICIENT_LATEST_EVENTS",
            "reference_event_count": len(reference_events),
            "current_event_count": len(current_events),
            "features": [],
            "interpretation": "Input drift cannot be estimated with the available latest-cohort event volume.",
        }

    reference = _feature_population_frame(reference_events)
    current = _feature_population_frame(current_events)
    if reference["status"] != "OK" or current["status"] != "OK":
        return {
            "status": (
                reference["status"]
                if reference["status"] != "OK"
                else current["status"]
            ),
            "reference_event_count": len(reference_events),
            "current_event_count": len(current_events),
            "reference_payload_status": reference["status"],
            "current_payload_status": current["status"],
            "reference_feature_count": len(reference["feature_columns"]),
            "current_feature_count": len(current["feature_columns"]),
            "features": [],
            "interpretation": "Feature populations were not compared because payload schema or numeric support was not reliable.",
        }

    if reference["feature_columns"] != current["feature_columns"]:
        return {
            "status": "FEATURE_SCHEMA_MISMATCH",
            "reference_event_count": len(reference_events),
            "current_event_count": len(current_events),
            "reference_feature_count": len(reference["feature_columns"]),
            "current_feature_count": len(current["feature_columns"]),
            "features": [],
            "interpretation": "Input feature schemas differ; PSI comparison is suppressed.",
        }

    if (
        len(reference["source_schema_versions"]) != 1
        or len(current["source_schema_versions"]) != 1
        or reference["source_schema_versions"] != current["source_schema_versions"]
    ):
        return {
            "status": "SOURCE_SCHEMA_VERSION_MISMATCH",
            "reference_event_count": len(reference_events),
            "current_event_count": len(current_events),
            "reference_source_schema_versions": reference["source_schema_versions"],
            "current_source_schema_versions": current["source_schema_versions"],
            "features": [],
            "interpretation": "Source schema versions differ; PSI comparison is suppressed because field semantics may have changed.",
        }

    results = []
    for column in reference["feature_columns"]:
        ref_values = reference["frame"][column].to_numpy(dtype=float)
        cur_values = current["frame"][column].to_numpy(dtype=float)
        ref_valid = ref_values[np.isfinite(ref_values)]
        cur_valid = cur_values[np.isfinite(cur_values)]
        reference_missing_rate = float(1.0 - len(ref_valid) / len(ref_values))
        current_missing_rate = float(1.0 - len(cur_valid) / len(cur_values))
        missing_rate_delta = current_missing_rate - reference_missing_rate
        minimum_valid_for_psi = max(10, min(20, minimum_events))
        psi = (
            _feature_psi(ref_valid, cur_valid)
            if len(ref_valid) >= minimum_valid_for_psi
            and len(cur_valid) >= minimum_valid_for_psi
            else None
        )
        if missing_rate_delta >= FEATURE_MISSINGNESS_DELTA_THRESHOLD:
            feature_status = "drift"
        elif psi is not None and psi >= FEATURE_DRIFT_THRESHOLD:
            feature_status = "drift"
        elif (
            abs(missing_rate_delta) >= FEATURE_MISSINGNESS_DELTA_THRESHOLD / 2
            or (psi is not None and psi >= FEATURE_DRIFT_WATCH_THRESHOLD)
        ):
            feature_status = "watch"
        elif psi is None:
            feature_status = "not_comparable"
        else:
            feature_status = "stable"

        results.append({
            "feature": column,
            "psi": psi,
            "status": feature_status,
            "reference_valid_count": int(len(ref_valid)),
            "current_valid_count": int(len(cur_valid)),
            "reference_missing_rate": reference_missing_rate,
            "current_missing_rate": current_missing_rate,
            "missing_rate_delta": float(missing_rate_delta),
        })

    results.sort(
        key=lambda item: (
            0 if item["status"] == "drift" else 1 if item["status"] == "watch" else 2,
            -(item["psi"] if item["psi"] is not None and np.isfinite(item["psi"]) else 1e12),
            item["feature"],
        )
    )
    if not results:
        status = "NO_COMPARABLE_NUMERIC_FEATURES"
    elif any(item["status"] == "drift" for item in results):
        status = "DRIFT_PRESENT"
    elif any(item["status"] == "watch" for item in results):
        status = "WATCH"
    else:
        status = "STABLE"

    return {
        "status": status,
        "reference_event_count": len(reference_events),
        "current_event_count": len(current_events),
        "feature_count": len(results),
        "drift_feature_count": sum(item["status"] == "drift" for item in results),
        "watch_feature_count": sum(item["status"] == "watch" for item in results),
        "reference_source_schema_versions": reference["source_schema_versions"],
        "current_source_schema_versions": current["source_schema_versions"],
        "reference_event_payload_sha256": reference["event_payload_sha256"],
        "current_event_payload_sha256": current["event_payload_sha256"],
        "features": results,
        "thresholds": {
            "psi_watch": FEATURE_DRIFT_WATCH_THRESHOLD,
            "psi_drift": FEATURE_DRIFT_THRESHOLD,
            "missing_rate_delta_drift": FEATURE_MISSINGNESS_DELTA_THRESHOLD,
        },
        "interpretation": (
            "Input-feature distribution drift is independent of matured-label model-performance degradation. "
            "PSI signals a population shift; it does not prove lower fraud-detection performance."
        ),
    }


def _monitoring_utc(value: datetime) -> datetime:
    """Normalize database timestamps, including SQLite's naive UTC values."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def evaluate_matured_label_drift(
    session_factory,
    *,
    tenant_id: int,
    environment: str,
    cohort_count: int = DEFAULT_DRIFT_COHORT_COUNT,
    cohort_days: int = DEFAULT_DRIFT_COHORT_DAYS,
    baseline_cohorts: int = DEFAULT_DRIFT_BASELINE_COHORTS,
    maturation_hours: int = 24,
    minimum_labeled_events: int = DEFAULT_DRIFT_MINIMUM_LABELS,
    minimum_class_count: int = DEFAULT_DRIFT_MINIMUM_CLASS_COUNT,
    minimum_feature_events: int = DEFAULT_DRIFT_MINIMUM_FEATURE_EVENTS,
    evaluated_at: datetime | None = None,
) -> dict:
    """Compare the active champion across non-overlapping, fully matured UTC cohorts.

    The most recent complete cohort is compared with the immediately preceding
    baseline cohorts. Only the latest adjudication revision is used. Alerts are
    advisory monitoring signals and never change cases, thresholds or deployments.
    """
    if not isinstance(tenant_id, int) or isinstance(tenant_id, bool) or tenant_id < 1:
        raise ValueError("A valid tenant ID is required.")
    if environment not in {"development", "testing", "production"}:
        raise ValueError("Unsupported evaluation environment.")
    if not isinstance(cohort_count, int) or not 4 <= cohort_count <= 16:
        raise ValueError("cohort_count must be between 4 and 16.")
    if not isinstance(cohort_days, int) or not 1 <= cohort_days <= 31:
        raise ValueError("cohort_days must be between 1 and 31.")
    if (
        not isinstance(baseline_cohorts, int)
        or not 1 <= baseline_cohorts < cohort_count
    ):
        raise ValueError("baseline_cohorts must be between 1 and cohort_count - 1.")
    if not isinstance(maturation_hours, int) or not 0 <= maturation_hours <= 720:
        raise ValueError("maturation_hours must be between 0 and 720.")
    if (
        not isinstance(minimum_labeled_events, int)
        or not 1 <= minimum_labeled_events <= 100_000
    ):
        raise ValueError("minimum_labeled_events must be between 1 and 100000.")
    if not isinstance(minimum_class_count, int) or not 1 <= minimum_class_count <= 10_000:
        raise ValueError("minimum_class_count must be between 1 and 10000.")

    if (
        not isinstance(minimum_feature_events, int)
        or isinstance(minimum_feature_events, bool)
        or not 20 <= minimum_feature_events <= 100_000
    ):
        raise ValueError("minimum_feature_events must be between 20 and 100000.")

    evaluated = _monitoring_utc(evaluated_at or datetime.now(UTC))
    matured_through = evaluated - timedelta(hours=maturation_hours)
    # Compare only complete UTC-day-aligned windows. This prevents the latest
    # partially elapsed cohort from looking artificially better or worse.
    latest_cohort_end = matured_through.replace(hour=0, minute=0, second=0, microsecond=0)
    cohort_width = timedelta(days=cohort_days)
    window_start = latest_cohort_end - cohort_width * cohort_count

    def median_metric(rows: list[dict], key: str) -> float | None:
        values = [
            float(row["metrics"][key])
            for row in rows
            if row["metrics"].get(key) is not None
        ]
        return float(np.median(np.asarray(values, dtype=float))) if values else None

    with tenant_session(session_factory, tenant_id) as session:
        deployment = session.get(ModelDeployment, environment)
        champion_version = deployment.active_model_version_id if deployment else None
        if not champion_version:
            return {
                "status": "NO_ACTIVE_CHAMPION",
                "tenant_id": tenant_id,
                "environment": environment,
                "evaluated_at": evaluated.isoformat(),
                "matured_through": matured_through.isoformat(),
                "cohorts": [],
                "baseline": None,
                "latest_cohort": None,
                "feature_drift": {"status": "NO_ACTIVE_CHAMPION", "features": []},
                "monitoring_domains": {
                    "input_feature_drift": {"status": "NO_ACTIVE_CHAMPION"},
                    "labelled_model_performance": {"status": "NO_ACTIVE_CHAMPION"},
                },
                "alerts": [],
                "automatic_actions": False,
            }

        events = session.scalars(
            select(TransactionEvent)
            .where(
                TransactionEvent.tenant_id == tenant_id,
                TransactionEvent.model_version_id == champion_version,
                TransactionEvent.created_at >= window_start,
                TransactionEvent.created_at < latest_cohort_end,
            )
            .order_by(TransactionEvent.created_at.desc(), TransactionEvent.id.desc())
            .limit(MAX_DRIFT_EVENTS + 1)
        ).all()
        truncated = len(events) > MAX_DRIFT_EVENTS
        # The descending query preserves the newest cohorts if the safety cap is hit.
        events = events[:MAX_DRIFT_EVENTS]
        event_buckets: list[list[TransactionEvent]] = [
            [] for _ in range(cohort_count)
        ]
        event_ids: list[int] = []
        for event in events:
            created_at = _monitoring_utc(event.created_at)
            bucket_index = int((created_at - window_start).total_seconds() // cohort_width.total_seconds())
            if 0 <= bucket_index < cohort_count:
                event_buckets[bucket_index].append(event)
                event_ids.append(event.id)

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

        cohort_reports: list[dict] = []
        for index, bucket_events in enumerate(event_buckets):
            period_start = window_start + cohort_width * index
            period_end = period_start + cohort_width
            records = []
            labeled_event_count = 0
            invalid_score_count = 0
            cohort_label_refs = []

            for event in bucket_events:
                label = latest_labels.get(event.id)
                if label is None:
                    continue
                labeled_event_count += 1
                cohort_label_refs.append((event.id, label.id))
                try:
                    score = float(event.model_score)
                except (TypeError, ValueError):
                    invalid_score_count += 1
                    continue
                if not np.isfinite(score):
                    invalid_score_count += 1
                    continue
                label_delay = max(
                    0.0,
                    (
                        _monitoring_utc(label.created_at)
                        - _monitoring_utc(event.created_at)
                    ).total_seconds()
                    / 3600.0,
                )
                records.append({
                    "label": bool(label.label),
                    "score": score,
                    "score_kind": event.score_kind,
                    "threshold": event.decision_threshold,
                    "label_delay_hours": label_delay,
                })

            metrics = _metrics(records)
            event_count = len(bucket_events)
            label_coverage = labeled_event_count / event_count if event_count else None
            scored_label_coverage = (
                len(records) / labeled_event_count if labeled_event_count else None
            )
            sufficient = (
                metrics["labeled_count"] >= minimum_labeled_events
                and metrics["positive_count"] >= minimum_class_count
                and metrics["negative_count"] >= minimum_class_count
                and metrics["average_precision"] is not None
            )
            cohort_digest = hashlib.sha256(
                json.dumps(
                    {
                        "tenant_id": tenant_id,
                        "environment": environment,
                        "model_version": champion_version,
                        "period_start": period_start.isoformat(),
                        "period_end": period_end.isoformat(),
                        "label_revisions": sorted(cohort_label_refs),
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            cohort_reports.append({
                "period_start": period_start.isoformat(),
                "period_end": period_end.isoformat(),
                "event_count": event_count,
                "labeled_event_count": labeled_event_count,
                "scored_labeled_event_count": metrics["labeled_count"],
                "label_coverage": label_coverage,
                "scored_label_coverage": scored_label_coverage,
                "invalid_score_count": invalid_score_count,
                "sufficient_evidence": sufficient,
                "metrics": metrics,
                "cohort_sha256": cohort_digest,
            })

        latest = cohort_reports[-1]
        baseline_rows = cohort_reports[-(baseline_cohorts + 1):-1]
        baseline_events = [
            event
            for bucket in event_buckets[-(baseline_cohorts + 1):-1]
            for event in bucket
        ]
        latest_events = list(event_buckets[-1])
        feature_drift = (
            {
                "status": "COHORT_TRUNCATED",
                "reference_event_count": len(baseline_events),
                "current_event_count": len(latest_events),
                "features": [],
                "interpretation": "Input drift comparison is suppressed because the event safety cap truncated the monitoring window.",
            }
            if truncated
            else _compare_feature_populations(
                baseline_events,
                latest_events,
                minimum_events=minimum_feature_events,
            )
        )
        baseline_ready = (
            len(baseline_rows) == baseline_cohorts
            and all(row["sufficient_evidence"] for row in baseline_rows)
        )
        latest_ready = latest["sufficient_evidence"]
        baseline = None
        alerts = []
        warnings = []

        if truncated:
            warnings.append(
                "The event safety cap was reached; partial cohorts are not used for alert comparisons."
            )
        else:
            if feature_drift["status"] == "DRIFT_PRESENT":
                alerts.append({
                    "code": "FEATURE_DISTRIBUTION_DRIFT",
                    "category": "input_drift",
                    "severity": "warning",
                    "observed": feature_drift["drift_feature_count"],
                    "threshold": FEATURE_DRIFT_THRESHOLD,
                    "message": "One or more input-feature populations shifted against the preceding matured-cohort baseline; this is not a model-performance degradation finding.",
                })
            elif feature_drift["status"] in {
                "FEATURE_SCHEMA_MISMATCH",
                "SOURCE_SCHEMA_VERSION_MISMATCH",
                "FEATURE_COUNT_EXCEEDED",
                "FEATURE_PAYLOAD_UNAVAILABLE",
                "PROHIBITED_FEATURE_NAMES",
            }:
                alerts.append({
                    "code": "FEATURE_SCHEMA_OR_PAYLOAD_ISSUE",
                    "category": "input_drift",
                    "severity": "warning",
                    "observed": feature_drift["status"],
                    "threshold": None,
                    "message": "Input feature payloads are not comparable with the preceding baseline; investigate the provider schema and payload contract before interpreting performance trends.",
                })
            elif feature_drift["status"] == "WATCH":
                alerts.append({
                    "code": "FEATURE_DISTRIBUTION_WATCH",
                    "category": "input_drift",
                    "severity": "info",
                    "observed": feature_drift["watch_feature_count"],
                    "threshold": FEATURE_DRIFT_WATCH_THRESHOLD,
                    "message": "Input-feature distributions show an early shift; review data and source mix. No performance degradation is implied.",
                })
            if (
                latest["event_count"] >= minimum_labeled_events
                and latest["label_coverage"] is not None
                and latest["label_coverage"] < DRIFT_MINIMUM_LABEL_COVERAGE
            ):
                alerts.append({
                    "code": "LABEL_COVERAGE_LOW",
                    "severity": "warning",
                    "observed": latest["label_coverage"],
                    "threshold": DRIFT_MINIMUM_LABEL_COVERAGE,
                    "message": "Too few events in the latest matured cohort have an adjudicated label.",
                })
            if (
                latest["labeled_event_count"] >= minimum_labeled_events
                and latest["scored_label_coverage"] is not None
                and latest["scored_label_coverage"] < 0.99
            ):
                alerts.append({
                    "code": "SCORED_LABEL_COVERAGE_LOW",
                    "severity": "warning",
                    "observed": latest["scored_label_coverage"],
                    "threshold": 0.99,
                    "message": "Some adjudicated events do not have a valid finite champion score.",
                })

            if baseline_ready:
                baseline_ap = median_metric(baseline_rows, "average_precision")
                baseline_brier = median_metric(baseline_rows, "brier_score")
                baseline_prevalence = float(np.median([
                    row["metrics"]["positive_count"] / row["metrics"]["labeled_count"]
                    for row in baseline_rows
                ]))
                baseline_coverage = float(np.median([
                    row["label_coverage"] for row in baseline_rows
                    if row["label_coverage"] is not None
                ]))
                baseline = {
                    "cohort_count": len(baseline_rows),
                    "period_start": baseline_rows[0]["period_start"],
                    "period_end": baseline_rows[-1]["period_end"],
                    "median_average_precision": baseline_ap,
                    "median_brier_score": baseline_brier,
                    "median_fraud_prevalence": baseline_prevalence,
                    "median_label_coverage": baseline_coverage,
                    "calibration_available": all(
                        row["metrics"]["calibration_metrics_available"]
                        for row in baseline_rows
                    ),
                    "cohort_sha256": hashlib.sha256(
                        "".join(row["cohort_sha256"] for row in baseline_rows).encode("ascii")
                    ).hexdigest(),
                }

                if latest_ready:
                    current_ap = latest["metrics"]["average_precision"]
                    if (
                        baseline_ap is not None
                        and current_ap is not None
                        and current_ap <= baseline_ap - DRIFT_AP_DROP_THRESHOLD
                    ):
                        alerts.append({
                            "code": "AVERAGE_PRECISION_DEGRADATION",
                            "severity": "warning",
                            "observed": current_ap,
                            "baseline": baseline_ap,
                            "delta": current_ap - baseline_ap,
                            "threshold": -DRIFT_AP_DROP_THRESHOLD,
                            "message": "Latest-cohort average precision is materially below the prior-cohort baseline.",
                        })

                    calibrated_baseline = all(
                        row["metrics"]["calibration_metrics_available"]
                        for row in baseline_rows
                    )
                    current_brier = latest["metrics"]["brier_score"]
                    if (
                        calibrated_baseline
                        and current_brier is not None
                        and baseline_brier is not None
                        and current_brier >= baseline_brier + DRIFT_BRIER_INCREASE_THRESHOLD
                    ):
                        alerts.append({
                            "code": "BRIER_SCORE_DEGRADATION",
                            "severity": "warning",
                            "observed": current_brier,
                            "baseline": baseline_brier,
                            "delta": current_brier - baseline_brier,
                            "threshold": DRIFT_BRIER_INCREASE_THRESHOLD,
                            "message": "Latest-cohort Brier score is materially worse than the calibrated baseline.",
                        })

                    current_prevalence = (
                        latest["metrics"]["positive_count"]
                        / latest["metrics"]["labeled_count"]
                    )
                    prevalence_ratio = (
                        current_prevalence / baseline_prevalence
                        if baseline_prevalence > 0
                        else None
                    )
                    lower_ratio, upper_ratio = DRIFT_PREVALENCE_RATIO_BOUNDS
                    if prevalence_ratio is not None and (
                        prevalence_ratio < lower_ratio or prevalence_ratio > upper_ratio
                    ):
                        alerts.append({
                            "code": "LABEL_PREVALENCE_SHIFT",
                            "severity": "info",
                            "observed": current_prevalence,
                            "baseline": baseline_prevalence,
                            "ratio": prevalence_ratio,
                            "threshold_ratio": [lower_ratio, upper_ratio],
                            "message": "The matured-label fraud prevalence differs materially from the recent baseline; review cohort and source mix.",
                        })

        performance_alert_codes = {
            "AVERAGE_PRECISION_DEGRADATION",
            "BRIER_SCORE_DEGRADATION",
        }
        performance_alerts = [
            item for item in alerts if item.get("code") in performance_alert_codes
        ]
        if truncated:
            performance_status = "COHORT_TRUNCATED"
        elif not baseline_ready:
            performance_status = "INSUFFICIENT_BASELINE_COHORTS"
        elif not latest_ready:
            performance_status = "INSUFFICIENT_LATEST_COHORT"
        elif performance_alerts:
            performance_status = "DEGRADATION_ALERT"
        else:
            performance_status = "NO_DEGRADATION_ALERT"

        if truncated:
            status = "COHORT_TRUNCATED"
        elif alerts:
            status = "ALERTS_PRESENT"
        elif not baseline_ready:
            status = "INSUFFICIENT_BASELINE_COHORTS"
        elif not latest_ready:
            status = "INSUFFICIENT_LATEST_COHORT"
        else:
            status = "OK"

        return {
            "status": status,
            "tenant_id": tenant_id,
            "environment": environment,
            "champion_model_version": champion_version,
            "evaluated_at": evaluated.isoformat(),
            "matured_through": matured_through.isoformat(),
            "window_start": window_start.isoformat(),
            "cohort_count": cohort_count,
            "cohort_days": cohort_days,
            "maturation_hours": maturation_hours,
            "baseline_cohort_count": baseline_cohorts,
            "minimum_labeled_events": minimum_labeled_events,
            "minimum_class_count": minimum_class_count,
            "cohort_truncated": truncated,
            "minimum_feature_events": minimum_feature_events,
            "cohorts": cohort_reports,
            "baseline": baseline,
            "latest_cohort": latest,
            "feature_drift": feature_drift,
            "monitoring_domains": {
                "input_feature_drift": {
                    "status": feature_drift["status"],
                    "alert_codes": [
                        item["code"] for item in alerts
                        if item.get("category") == "input_drift"
                    ],
                },
                "labelled_model_performance": {
                    "status": performance_status,
                    "alert_codes": [item["code"] for item in performance_alerts],
                },
            },
            "alerts": alerts,
            "warnings": warnings,
            "policy": {
                "average_precision_drop_threshold": DRIFT_AP_DROP_THRESHOLD,
                "brier_score_increase_threshold": DRIFT_BRIER_INCREASE_THRESHOLD,
                "prevalence_ratio_bounds": list(DRIFT_PREVALENCE_RATIO_BOUNDS),
                "minimum_label_coverage": DRIFT_MINIMUM_LABEL_COVERAGE,
                "automatic_actions": False,
                "scope": "One active champion version; tenant-scoped, non-overlapping, fully matured UTC cohorts.",
            },
        }



def _canonical_report(report: dict) -> tuple[dict, str]:
    encoded = json.dumps(
        report,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return json.loads(encoded.decode("utf-8")), hashlib.sha256(encoded).hexdigest()


def _iso(value: datetime | None) -> str | None:
    return _monitoring_utc(value).isoformat() if value is not None else None


def _alert_dict(alert: ModelMonitoringAlert) -> dict:
    return {
        "id": alert.id,
        "tenant_id": alert.tenant_id,
        "environment": alert.environment,
        "champion_model_version": alert.champion_model_version_id,
        "code": alert.alert_code,
        "severity": alert.severity,
        "status": alert.status,
        "first_seen_at": _iso(alert.first_seen_at),
        "last_seen_at": _iso(alert.last_seen_at),
        "occurrence_count": alert.occurrence_count,
        "latest_run_id": alert.latest_run_id,
        "details": alert.details,
        "acknowledged_by_user_id": alert.acknowledged_by_user_id,
        "acknowledged_at": _iso(alert.acknowledged_at),
        "acknowledgement_rationale": alert.acknowledgement_rationale,
        "resolved_by_user_id": alert.resolved_by_user_id,
        "resolved_at": _iso(alert.resolved_at),
        "resolution_rationale": alert.resolution_rationale,
    }


def persist_matured_label_drift_run(
    session_factory,
    report: dict,
    *,
    tenant_id: int,
    environment: str,
    created_by_user_id: int | None = None,
    notifications_enabled: bool = False,
) -> dict:
    """Persist an immutable aggregate report and upsert its active alert incidents."""
    if not isinstance(report, dict):
        raise ValueError("A monitoring report object is required.")
    if report.get("tenant_id") != tenant_id or report.get("environment") != environment:
        raise ValueError("Monitoring report tenant and environment do not match the persistence scope.")
    if environment not in {"development", "testing", "production"}:
        raise ValueError("Unsupported monitoring environment.")
    canonical_report, report_sha256 = _canonical_report(report)
    champion_version = report.get("champion_model_version")
    alerts = canonical_report.get("alerts", [])
    if alerts and not champion_version:
        raise ValueError("Monitoring alerts require an identified active champion model.")
    evaluated_at = datetime.fromisoformat(canonical_report["evaluated_at"])
    evaluated_at = _monitoring_utc(evaluated_at)
    run_id = str(uuid4())
    now = datetime.now(UTC)

    with tenant_session(session_factory, tenant_id) as session:
        run = ModelMonitoringRun(
            id=run_id,
            tenant_id=tenant_id,
            environment=environment,
            champion_model_version_id=champion_version,
            status=str(canonical_report.get("status", "UNKNOWN"))[:40],
            evaluated_at=evaluated_at,
            report=canonical_report,
            report_sha256=report_sha256,
            created_by_user_id=created_by_user_id,
            created_at=now,
        )
        session.add(run)
        session.flush()

        alert_ids = []
        for item in alerts:
            code = str(item.get("code", "")).strip()
            severity = str(item.get("severity", "warning")).strip().lower()
            if not code or len(code) > 80 or severity not in {"info", "warning", "critical"}:
                raise ValueError("Monitoring alert contains an unsupported code or severity.")
            incident = session.scalar(
                select(ModelMonitoringAlert)
                .where(
                    ModelMonitoringAlert.tenant_id == tenant_id,
                    ModelMonitoringAlert.environment == environment,
                    ModelMonitoringAlert.champion_model_version_id == champion_version,
                    ModelMonitoringAlert.alert_code == code,
                    ModelMonitoringAlert.status.in_(("OPEN", "ACKNOWLEDGED")),
                )
                .order_by(ModelMonitoringAlert.id.asc())
                .limit(1)
                .with_for_update()
            )
            details = item if isinstance(item, dict) else {"message": "Monitoring alert"}
            if incident is None:
                incident = ModelMonitoringAlert(
                    tenant_id=tenant_id,
                    environment=environment,
                    champion_model_version_id=champion_version,
                    alert_code=code,
                    severity=severity,
                    status="OPEN",
                    first_seen_at=evaluated_at,
                    last_seen_at=evaluated_at,
                    occurrence_count=1,
                    latest_run_id=run_id,
                    details=details,
                )
                session.add(incident)
                session.flush()
                action = "OPENED"
            else:
                action = "REPEATED"
                # Acknowledgement is deliberately retained when the same incident recurs.
            session.add(
                ModelMonitoringAlertEvent(
                    tenant_id=tenant_id,
                    alert_id=incident.id,
                    run_id=run_id,
                    action=action,
                    actor_user_id=None,
                    rationale="",
                    details={
                        "severity": severity,
                        "report_sha256": report_sha256,
                    },
                    created_at=now,
                )
            )
            # Insert lifecycle evidence first. A REPEATED incident update is allowed
            # only when the matching event already exists in the same transaction.
            session.flush()
            if action == "REPEATED":
                incident.last_seen_at = max(
                    _monitoring_utc(incident.last_seen_at), evaluated_at
                )
                incident.occurrence_count += 1
                incident.latest_run_id = run_id
                incident.details = details
                session.flush()
            alert_ids.append(incident.id)

            if notifications_enabled:
                notification_payload = {
                    "schema": "fraudlens.monitoring.alert.v1",
                    "notification_type": action.lower(),
                    "notification_idempotency_scope": f"alert:{incident.id}:run:{run_id}",
                    "tenant_id": tenant_id,
                    "environment": environment,
                    "model_version": champion_version,
                    "alert": {
                        "id": incident.id,
                        "code": code,
                        "severity": severity,
                        "status": incident.status,
                        "occurrence_count": incident.occurrence_count,
                        "first_seen_at": _iso(incident.first_seen_at),
                        "last_seen_at": _iso(incident.last_seen_at),
                        "details": details,
                    },
                    "monitoring_run": {
                        "id": run_id,
                        "report_sha256": report_sha256,
                        "evaluated_at": evaluated_at.isoformat(),
                        "status": run.status,
                    },
                }
                session.add(
                    ModelMonitoringNotification(
                        tenant_id=tenant_id,
                        alert_id=incident.id,
                        run_id=run_id,
                        payload=notification_payload,
                        status="PENDING",
                        attempts=0,
                        available_at=now,
                        created_at=now,
                    )
                )
        session.commit()

    return {
        "run_id": run_id,
        "tenant_id": tenant_id,
        "environment": environment,
        "report_sha256": report_sha256,
        "alert_ids": alert_ids,
        "alert_count": len(alert_ids),
        "notifications_queued": len(alert_ids) if notifications_enabled else 0,
        "notifications_enabled": notifications_enabled,
    }


def get_matured_label_monitoring_run(
    session_factory,
    *,
    tenant_id: int,
    run_id: str,
) -> dict:
    """Fetch a tenant-scoped immutable snapshot and verify its canonical digest."""
    if not isinstance(run_id, str) or not run_id or len(run_id) > 36:
        raise ValueError("A valid monitoring run ID is required.")
    with tenant_session(session_factory, tenant_id) as session:
        row = session.scalar(
            select(ModelMonitoringRun).where(
                ModelMonitoringRun.id == run_id,
                ModelMonitoringRun.tenant_id == tenant_id,
            )
        )
        if row is None:
            raise ValueError("Monitoring run was not found.")
        _canonical, calculated_sha256 = _canonical_report(row.report)
        integrity_valid = hmac.compare_digest(
            calculated_sha256,
            row.report_sha256,
        )
        return {
            "run_id": row.id,
            "tenant_id": row.tenant_id,
            "environment": row.environment,
            "champion_model_version": row.champion_model_version_id,
            "status": row.status,
            "evaluated_at": _iso(row.evaluated_at),
            "created_at": _iso(row.created_at),
            "report_sha256": row.report_sha256,
            "calculated_sha256": calculated_sha256,
            "integrity_valid": integrity_valid,
            "report": row.report,
        }


def list_matured_label_monitoring_runs(
    session_factory,
    *,
    tenant_id: int,
    limit: int = 20,
) -> list[dict]:
    if not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("Monitoring run limit must be between 1 and 100.")
    with tenant_session(session_factory, tenant_id) as session:
        rows = session.scalars(
            select(ModelMonitoringRun)
            .where(ModelMonitoringRun.tenant_id == tenant_id)
            .order_by(ModelMonitoringRun.evaluated_at.desc(), ModelMonitoringRun.id.desc())
            .limit(limit)
        ).all()
        return [
            {
                "run_id": row.id,
                "environment": row.environment,
                "champion_model_version": row.champion_model_version_id,
                "status": row.status,
                "evaluated_at": _iso(row.evaluated_at),
                "created_at": _iso(row.created_at),
                "report_sha256": row.report_sha256,
                "alert_codes": [
                    item.get("code")
                    for item in row.report.get("alerts", [])
                    if isinstance(item, dict)
                ],
                "cohort_count": len(row.report.get("cohorts", [])),
            }
            for row in rows
        ]


def list_matured_label_monitoring_alerts(
    session_factory,
    *,
    tenant_id: int,
    status: str | None = None,
    limit: int = 100,
) -> list[dict]:
    if not isinstance(limit, int) or not 1 <= limit <= 200:
        raise ValueError("Monitoring alert limit must be between 1 and 200.")
    allowed = {"OPEN", "ACKNOWLEDGED", "RESOLVED"}
    if status is not None and status.upper() not in allowed:
        raise ValueError("Unsupported monitoring alert status.")
    statement = select(ModelMonitoringAlert).where(
        ModelMonitoringAlert.tenant_id == tenant_id
    )
    if status:
        statement = statement.where(ModelMonitoringAlert.status == status.upper())
    with tenant_session(session_factory, tenant_id) as session:
        rows = session.scalars(
            statement.order_by(
                ModelMonitoringAlert.last_seen_at.desc(),
                ModelMonitoringAlert.id.desc(),
            ).limit(limit)
        ).all()
        return [_alert_dict(row) for row in rows]


def list_matured_label_monitoring_alert_events(
    session_factory,
    *,
    tenant_id: int,
    alert_id: int,
) -> list[dict]:
    with tenant_session(session_factory, tenant_id) as session:
        alert = session.scalar(
            select(ModelMonitoringAlert).where(
                ModelMonitoringAlert.id == alert_id,
                ModelMonitoringAlert.tenant_id == tenant_id,
            )
        )
        if alert is None:
            raise ValueError("Monitoring alert was not found.")
        rows = session.scalars(
            select(ModelMonitoringAlertEvent)
            .where(
                ModelMonitoringAlertEvent.alert_id == alert_id,
                ModelMonitoringAlertEvent.tenant_id == tenant_id,
            )
            .order_by(ModelMonitoringAlertEvent.id.asc())
        ).all()
        return [
            {
                "id": row.id,
                "action": row.action,
                "run_id": row.run_id,
                "actor_user_id": row.actor_user_id,
                "rationale": row.rationale,
                "details": row.details,
                "created_at": _iso(row.created_at),
            }
            for row in rows
        ]


def transition_matured_label_monitoring_alert(
    session_factory,
    *,
    tenant_id: int,
    alert_id: int,
    actor_user_id: int,
    action: str,
    rationale: str,
) -> dict:
    """Acknowledge OPEN or resolve ACKNOWLEDGED incidents with immutable operator evidence."""
    if action not in {"ACKNOWLEDGED", "RESOLVED"}:
        raise ValueError("Unsupported monitoring alert action.")
    clean_reason = str(rationale or "").strip()
    if len(clean_reason) < 20 or len(clean_reason) > 500:
        raise ValueError("Provide an operator rationale between 20 and 500 characters.")
    if not isinstance(actor_user_id, int) or actor_user_id < 1:
        raise ValueError("A valid operator identity is required.")

    now = datetime.now(UTC)
    with tenant_session(session_factory, tenant_id) as session:
        alert = session.scalar(
            select(ModelMonitoringAlert)
            .where(
                ModelMonitoringAlert.id == alert_id,
                ModelMonitoringAlert.tenant_id == tenant_id,
            )
            .with_for_update()
        )
        if alert is None:
            raise ValueError("Monitoring alert was not found.")
        expected = "OPEN" if action == "ACKNOWLEDGED" else "ACKNOWLEDGED"
        target = action
        if alert.status != expected:
            raise ValueError(
                f"Monitoring alert must be {expected.lower()} before it can be {target.lower()}."
            )
        session.add(
            ModelMonitoringAlertEvent(
                tenant_id=tenant_id,
                alert_id=alert.id,
                run_id=None,
                action=action,
                actor_user_id=actor_user_id,
                rationale=clean_reason,
                details={},
                created_at=now,
            )
        )
        session.flush()
        if action == "ACKNOWLEDGED":
            alert.status = "ACKNOWLEDGED"
            alert.acknowledged_by_user_id = actor_user_id
            alert.acknowledged_at = now
            alert.acknowledgement_rationale = clean_reason
        else:
            alert.status = "RESOLVED"
            alert.resolved_by_user_id = actor_user_id
            alert.resolved_at = now
            alert.resolution_rationale = clean_reason
        session.commit()
        return _alert_dict(alert)
