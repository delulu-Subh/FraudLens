"""End-to-end baseline training with validation-only threshold selection."""

from __future__ import annotations

import hashlib
import json
import platform
import uuid
from dataclasses import replace
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from fraudlens.data.schema import validate_binary_dataset
from fraudlens.data.split import split_dataset
from fraudlens.metrics import (
    bootstrap_metric_intervals,
    choose_cost_threshold,
    evaluate_calibration,
    evaluate_scores,
)
from fraudlens.models.calibration import apply_score_calibrator, fit_score_calibrator
from fraudlens.models.factory import (
    MODEL_CATALOG,
    build_isolation_forest,
    build_reconstruction_model,
    build_supervised_models,
)


def _model_scores(model, X: pd.DataFrame) -> np.ndarray:
    if hasattr(model, "predict_proba"):
        return np.asarray(model.predict_proba(X)[:, 1], dtype=float)
    if hasattr(model, "decision_function"):
        # Binary classifiers orient positive margins toward class 1. Anomaly
        # estimators are handled explicitly at their call sites and may invert scores.
        return np.asarray(model.decision_function(X), dtype=float)
    raise TypeError(f"Model {type(model).__name__} does not expose a supported score method.")


def _package_version(package: str) -> str | None:
    try:
        return version(package)
    except PackageNotFoundError:
        return None


def _split_window(split, time_column: str = "Time") -> dict:
    result = {}
    for name, X in (
        ("train", split.X_train),
        ("calibration", split.X_calibration),
        ("validation", split.X_valid),
        ("test", split.X_test),
    ):
        period = {"rows": int(len(X))}
        if time_column in X.columns:
            period["time_min"] = float(X[time_column].min())
            period["time_max"] = float(X[time_column].max())
        result[name] = period
    return result


def _json_safe(value):
    """Convert model parameters and metadata into JSON-compatible values."""
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, np.ndarray):
        return value.tolist()
    if isinstance(value, np.generic):
        return value.item()
    if isinstance(value, Path):
        return value.name
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _describe_model(model) -> dict:
    """Record estimator classes and shallow parameters without fitted state."""
    if hasattr(model, "steps"):
        return {
            "class": type(model).__name__,
            "steps": [
                {
                    "name": name,
                    "class": type(estimator).__name__,
                    "parameters": _json_safe(estimator.get_params(deep=False)),
                }
                for name, estimator in model.steps
            ],
        }
    if hasattr(model, "estimator") and hasattr(model.estimator, "get_params"):
        return {
            "class": type(model).__name__,
            "random_state": getattr(model, "random_state", None),
            "estimator": {
                "class": type(model.estimator).__name__,
                "parameters": _json_safe(model.estimator.get_params(deep=False)),
            },
        }
    parameters = model.get_params(deep=False) if hasattr(model, "get_params") else {}
    return {"class": type(model).__name__, "parameters": _json_safe(parameters)}


def _file_sha256(path: str | Path | None) -> str | None:
    if path is None:
        return None
    source = Path(path)
    if not source.is_file():
        return None
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _class_counts(labels: pd.Series) -> dict[str, int]:
    return {str(key): int(value) for key, value in labels.value_counts().sort_index().items()}


def train_and_evaluate(
    frame: pd.DataFrame,
    output_path: str | Path,
    target_column: str | None = None,
    false_positive_cost: float = 5.0,
    false_negative_cost: float = 500.0,
    review_capacity: int | None = None,
    include_autoencoder: bool = True,
    exclude_columns: list[str] | None = None,
    random_state: int = 42,
    bootstrap_replicates: int = 200,
    source_path: str | Path | None = None,
    feature_schema_version: str = "legacy-pca-v1",
    entity_column: str | None = None,
    entity_disjoint: bool = False,
) -> dict:
    if (
        not isinstance(feature_schema_version, str)
        or not feature_schema_version.strip()
        or len(feature_schema_version) > 32
    ):
        raise ValueError("feature_schema_version must be a non-empty version string of at most 32 characters.")
    if random_state < 0:
        raise ValueError("random_state must be non-negative.")
    if bootstrap_replicates < 0:
        raise ValueError("bootstrap_replicates must be non-negative.")
    if entity_disjoint and entity_column is None:
        raise ValueError("entity_disjoint requires entity_column.")

    if entity_column is not None:
        if not isinstance(entity_column, str) or not entity_column.strip():
            raise ValueError("entity_column must be a non-empty column name.")
        if entity_column not in frame.columns:
            raise ValueError(f"Entity column {entity_column!r} does not exist.")
        if frame[entity_column].isna().any():
            raise ValueError(f"Entity column {entity_column!r} contains missing values.")
        for value in frame[entity_column].to_numpy():
            scalar = value.item() if isinstance(value, np.generic) else value
            if isinstance(scalar, bool) or not (
                isinstance(scalar, (str, int, float))
                and (not isinstance(scalar, float) or np.isfinite(scalar))
                and (not isinstance(scalar, str) or bool(scalar.strip()))
            ):
                raise ValueError(
                    "Entity IDs must be non-empty strings or finite numeric values."
                )
        if entity_column == target_column:
            raise ValueError("entity_column cannot be the target column.")

    feature_exclusions = list(exclude_columns or [])
    if entity_column is not None and entity_column not in feature_exclusions:
        feature_exclusions.append(entity_column)
    clean, profile = validate_binary_dataset(
        frame,
        target_column,
        exclude_columns=feature_exclusions,
    )
    if entity_column == profile.target_column:
        raise ValueError("entity_column cannot be the target column.")
    split_features = list(profile.feature_columns)
    if entity_column is not None:
        split_features.append(entity_column)
    split = split_dataset(
        clean,
        split_features,
        profile.target_column,
        random_state=random_state,
        entity_column=entity_column if entity_disjoint else None,
        entity_disjoint=entity_disjoint,
    )
    entity_groups_test = None
    if entity_column is not None:
        entity_groups_test = split.X_test[entity_column].to_numpy(copy=True)
        split = replace(
            split,
            X_train=split.X_train.drop(columns=[entity_column]),
            X_calibration=split.X_calibration.drop(columns=[entity_column]),
            X_valid=split.X_valid.drop(columns=[entity_column]),
            X_test=split.X_test.drop(columns=[entity_column]),
        )
    if split.y_train.nunique() != 2:
        raise ValueError("The training partition must contain both classes.")

    fitted: dict[str, object] = {}
    result_rows: list[dict] = []
    validation_scores: dict[str, np.ndarray] = {}
    validation_raw_scores: dict[str, np.ndarray] = {}
    thresholds: dict[str, float] = {}
    metrics_by_model: dict[str, dict] = {}
    calibration_metrics_by_model: dict[str, dict] = {}
    test_scores: dict[str, np.ndarray] = {}
    test_raw_scores: dict[str, np.ndarray] = {}
    calibrators: dict[str, object] = {}
    validation_quantiles: dict[str, list[float]] = {}
    confidence_intervals: dict[str, dict] = {}
    y_train = split.y_train
    bootstrap_seed = random_state + 1000

    def evaluate_candidate(
        name: str, valid_scores, valid_raw_values, test_values, test_raw_values, threshold: float
    ) -> None:
        test_metrics = evaluate_scores(
            split.y_test, test_values, threshold, false_positive_cost, false_negative_cost
        )
        calibration_metrics = evaluate_calibration(split.y_test, test_values)
        calibration_metrics_by_model[name] = calibration_metrics
        intervals = (
            bootstrap_metric_intervals(
                split.y_test,
                test_values,
                threshold,
                false_positive_cost,
                false_negative_cost,
                n_bootstrap=bootstrap_replicates,
                random_state=bootstrap_seed,
                groups=entity_groups_test,
            )
            if bootstrap_replicates
            else {}
        )
        validation_scores[name] = np.asarray(valid_scores, dtype=float)
        validation_raw_scores[name] = np.asarray(valid_raw_values, dtype=float)
        test_scores[name] = np.asarray(test_values, dtype=float)
        test_raw_scores[name] = np.asarray(test_raw_values, dtype=float)
        thresholds[name] = float(threshold)
        metrics_by_model[name] = test_metrics
        confidence_intervals[name] = intervals
        validation_quantiles[name] = [
            float(x) for x in np.quantile(valid_scores, [0.50, 0.90, 0.99])
        ]
        result_rows.append(
            {
                "model": name,
                **test_metrics,
                "calibration": calibration_metrics,
                "confidence_intervals": intervals,
            }
        )

    candidates = build_supervised_models(y_train, random_state=random_state)
    for name, model in candidates.items():
        model.fit(split.X_train, y_train)
        calibration_raw = _model_scores(model, split.X_calibration)
        calibrator = fit_score_calibrator(
            split.y_calibration, calibration_raw, random_state=random_state
        )
        valid_raw = _model_scores(model, split.X_valid)
        valid_scores = apply_score_calibrator(calibrator, valid_raw)
        threshold, _ = choose_cost_threshold(
            split.y_valid, valid_scores, false_positive_cost, false_negative_cost, review_capacity
        )
        model_test_raw = _model_scores(model, split.X_test)
        model_test_scores = apply_score_calibrator(calibrator, model_test_raw)
        fitted[name] = model
        calibrators[name] = calibrator
        evaluate_candidate(name, valid_scores, valid_raw, model_test_scores, model_test_raw, threshold)

    # Unsupervised models are trained only on transactions labelled legitimate in the training window.
    legitimate_train = split.X_train.loc[y_train == 0]
    if len(legitimate_train) < 100:
        raise ValueError("Too few legitimate training rows for anomaly-detection baselines.")

    train_fraud_rate = float(y_train.mean())
    isolation = build_isolation_forest(
        contamination=min(max(train_fraud_rate, 0.001), 0.5), random_state=random_state
    )
    isolation.fit(legitimate_train)
    isolation_calibration_raw = -isolation.decision_function(split.X_calibration)
    isolation_calibrator = fit_score_calibrator(
        split.y_calibration, isolation_calibration_raw, random_state=random_state
    )
    isolation_valid_raw = -isolation.decision_function(split.X_valid)
    isolation_valid = apply_score_calibrator(isolation_calibrator, isolation_valid_raw)
    isolation_threshold, _ = choose_cost_threshold(
        split.y_valid, isolation_valid, false_positive_cost, false_negative_cost, review_capacity
    )
    isolation_test_raw = -isolation.decision_function(split.X_test)
    isolation_test = apply_score_calibrator(isolation_calibrator, isolation_test_raw)
    fitted["isolation_forest"] = isolation
    calibrators["isolation_forest"] = isolation_calibrator
    evaluate_candidate(
        "isolation_forest", isolation_valid, isolation_valid_raw,
        isolation_test, isolation_test_raw, isolation_threshold
    )

    if include_autoencoder:
        autoencoder = build_reconstruction_model(random_state=random_state)
        autoencoder.fit(legitimate_train)
        ae_calibration_raw = autoencoder.reconstruction_error(split.X_calibration)
        ae_calibrator = fit_score_calibrator(
            split.y_calibration, ae_calibration_raw, random_state=random_state
        )
        ae_valid_raw = autoencoder.reconstruction_error(split.X_valid)
        ae_valid = apply_score_calibrator(ae_calibrator, ae_valid_raw)
        ae_threshold, _ = choose_cost_threshold(
            split.y_valid, ae_valid, false_positive_cost, false_negative_cost, review_capacity
        )
        ae_test_raw = autoencoder.reconstruction_error(split.X_test)
        ae_test = apply_score_calibrator(ae_calibrator, ae_test_raw)
        fitted["mlp_autoencoder"] = autoencoder
        calibrators["mlp_autoencoder"] = ae_calibrator
        evaluate_candidate(
            "mlp_autoencoder", ae_valid, ae_valid_raw, ae_test, ae_test_raw, ae_threshold
        )

    # Rank candidates only on validation data. The final test partition is not
    # consulted for champion selection or leaderboard ordering.
    validation_costs = {}
    validation_leaderboard = []
    for name, values in validation_scores.items():
        validation_threshold, val_metrics = choose_cost_threshold(
            split.y_valid,
            values,
            false_positive_cost,
            false_negative_cost,
            review_capacity,
        )
        validation_costs[name] = float(val_metrics["estimated_operating_cost"])
        validation_leaderboard.append({
            "model": name,
            "family": MODEL_CATALOG.get(name, {}).get("family", "anomaly_detection"),
            "validation_threshold": float(validation_threshold),
            "validation_average_precision": float(val_metrics["average_precision"]),
            "validation_roc_auc": float(val_metrics["roc_auc"]),
            "validation_precision": float(val_metrics["precision"]),
            "validation_recall": float(val_metrics["recall"]),
            "validation_alerts": int(val_metrics["alerts"]),
            "validation_alert_rate": float(val_metrics["alert_rate"]),
            "validation_estimated_operating_cost": float(val_metrics["estimated_operating_cost"]),
        })
    validation_leaderboard.sort(
        key=lambda row: (
            row["validation_estimated_operating_cost"],
            -row["validation_average_precision"],
            row["validation_alerts"],
            row["model"],
        )
    )
    for rank, item in enumerate(validation_leaderboard, start=1):
        item["validation_rank"] = rank
    champion = validation_leaderboard[0]["model"]

    created_at = datetime.now(UTC).isoformat()
    dataset_sha256 = hashlib.sha256(
        pd.util.hash_pandas_object(clean, index=True).to_numpy().tobytes()
    ).hexdigest()
    runtime_versions = {
        "python": platform.python_version(),
        "numpy": _package_version("numpy"),
        "pandas": _package_version("pandas"),
        "scikit_learn": _package_version("scikit-learn"),
        "xgboost": _package_version("xgboost"),
        "lightgbm": _package_version("lightgbm"),
        "catboost": _package_version("catboost"),
        "imbalanced_learn": _package_version("imbalanced-learn"),
        "shap": _package_version("shap"),
        "flask": _package_version("flask"),
        "sqlalchemy": _package_version("SQLAlchemy"),
        "joblib": _package_version("joblib"),
    }
    bootstrap_method = (
        "stratified_entity_cluster_percentile_bootstrap"
        if entity_groups_test is not None
        else "stratified_row_percentile_bootstrap"
    )
    test_entity_count = (
        int(len(pd.unique(entity_groups_test)))
        if entity_groups_test is not None
        else None
    )
    evaluation_limitations = [
        "Bootstrap intervals condition on the observed test class counts or entity label-composition strata.",
        "Cost inputs are illustrative assumptions unless externally validated.",
        "Each raw model is calibrated with a sigmoid fitted only on the dedicated calibration partition.",
        "Calibration quality may deteriorate under prevalence or feature drift and must be reassessed on matured labels.",
    ]
    if entity_groups_test is None:
        evaluation_limitations.append(
            "Row bootstrap does not account for temporal or entity-level dependence."
        )
    else:
        evaluation_limitations.append(
            "Entity-cluster bootstrap resamples whole entities within observed negative-only, positive-only and mixed-label strata."
        )
        if entity_disjoint:
            evaluation_limitations.append(
                "Purged chronological entity-disjoint splitting removes entities whose observed rows cross a partition boundary; retained and purged counts are recorded in split metadata."
            )
        else:
            evaluation_limitations.append(
                "Entity-cluster bootstrap does not enforce entity-disjoint training, calibration, validation and test partitions."
            )
        evaluation_limitations.append(
            "Entity-cluster bootstrap does not account for temporal dependence between entities."
        )

    training_manifest = {
        "training_run_id": uuid.uuid4().hex,
        "created_at": created_at,
        "source_filename": Path(source_path).name if source_path is not None else None,
        "source_file_sha256": _file_sha256(source_path),
        "canonical_dataset_sha256": dataset_sha256,
        "row_count": int(len(clean)),
        "class_counts": {
            "train": _class_counts(split.y_train),
            "calibration": _class_counts(split.y_calibration),
            "validation": _class_counts(split.y_valid),
            "test": _class_counts(split.y_test),
        },
        "target_column": profile.target_column,
        "feature_columns": list(profile.feature_columns),
        "feature_schema_version": feature_schema_version.strip(),
        "split_strategy": split.strategy,
        "split_boundaries": _split_window(split),
        "entity_disjoint_split": {
            "enabled": bool(entity_disjoint),
            "entity_column": entity_column if entity_disjoint else None,
            "metadata": split.split_metadata,
        },
        "random_state": int(random_state),
        "calibration": {
            "method": "platt_sigmoid",
            "partition": "dedicated_calibration",
            "rows": int(len(split.y_calibration)),
            "class_counts": _class_counts(split.y_calibration),
            "class_reweighting": False,
            "calibration_metrics_reported_on": "final_test",
        },
        "bootstrap": {
            "method": bootstrap_method,
            "resampling_unit": "entity_cluster" if entity_groups_test is not None else "row",
            "entity_column": entity_column,
            "test_entity_count": test_entity_count,
            "replicates": int(bootstrap_replicates),
            "random_state": int(bootstrap_seed),
            "confidence_level": 0.95,
        },
        "cost_assumptions": {
            "false_positive_cost": float(false_positive_cost),
            "false_negative_cost": float(false_negative_cost),
            "review_capacity": review_capacity,
        },
        "candidate_models": [
            {
                "name": name,
                "family": metadata["family"],
                "optional_extra": metadata["extra"],
                "available": name in fitted,
            }
            for name, metadata in MODEL_CATALOG.items()
        ],
        "model_parameters": {name: _describe_model(model) for name, model in fitted.items()},
        "runtime_versions": runtime_versions,
        "limitations": evaluation_limitations,
    }

    bundle = {
        "format_version": 1,
        "created_at": created_at,
        "training_manifest": training_manifest,
        "dataset_sha256": dataset_sha256,
        "runtime_versions": runtime_versions,
        "split_boundaries": _split_window(split),
        "test_labels": split.y_test.to_numpy(dtype=int),
        "test_scores": test_scores,
        "test_raw_scores": test_raw_scores,
        "validation_raw_scores": validation_raw_scores,
        "calibrators": calibrators,
        "champion": champion,
        "models": fitted,
        "feature_columns": list(profile.feature_columns),
        "feature_schema_version": feature_schema_version.strip(),
        "background_features": split.X_train.sample(
            min(100, len(split.X_train)), random_state=random_state
        ).copy(),
        "target_column": profile.target_column,
        "thresholds": thresholds,
        "validation_quantiles": validation_quantiles,
        "validation_scores": {
            name: np.asarray(values, dtype=float) for name, values in validation_scores.items()
        },
        "split_strategy": split.strategy,
        "dataset_profile": profile.__dict__,
        "cost_assumptions": training_manifest["cost_assumptions"],
        "validation_operating_costs": validation_costs,
        "validation_leaderboard": validation_leaderboard,
        "test_metrics": metrics_by_model,
        "test_confidence_intervals": confidence_intervals,
    }
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, out)

    entity_split_note = (
        "The chronological training, calibration, validation and test partitions are entity-disjoint "
        "after cross-boundary entities were purged."
        if entity_disjoint
        else "The split did not enforce entity-disjoint partitions."
    )
    bootstrap_dependence_note = (
        "Whole-entity resampling reflects within-entity dependence but does not account for temporal dependence."
        if entity_groups_test is not None
        else "Stratified row resampling does not account for entity-level or temporal dependence."
    )
    report = {
        "created_at": created_at,
        "training_run_id": training_manifest["training_run_id"],
        "champion": champion,
        "split_strategy": split.strategy,
        "split_boundaries": bundle["split_boundaries"],
        "dataset_sha256": dataset_sha256,
        "runtime_versions": runtime_versions,
        "dataset_profile": profile.__dict__,
        "validation_operating_costs": validation_costs,
        "validation_leaderboard": validation_leaderboard,
        "models": result_rows,
        "thresholds": thresholds,
        "training_manifest": training_manifest,
        "note": (
            "Models were fitted on the training partition; sigmoid calibrators were fitted on the separate "
            "calibration partition; operating thresholds were selected on validation data; and test metrics "
            "are a one-time final holdout estimate. Bootstrap uncertainty uses "
            + (
                "whole-entity cluster resampling conditioned on test cluster label composition"
                if entity_groups_test is not None
                else "stratified row resampling conditioned on test class counts"
            )
            + ". "
            + entity_split_note
            + " "
            + bootstrap_dependence_note
        ),
    }
    report_path = out.with_name("training_report.json")
    report_path.write_text(json.dumps(report, indent=2, default=list), encoding="utf-8")
    manifest_path = out.with_name("training_manifest.json")
    manifest_path.write_text(json.dumps(training_manifest, indent=2, default=list), encoding="utf-8")
    return report
