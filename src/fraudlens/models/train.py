"""End-to-end baseline training with validation-only threshold selection."""

from __future__ import annotations

import hashlib
import json
import platform
import uuid
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from fraudlens.data.schema import validate_binary_dataset
from fraudlens.data.split import split_dataset
from fraudlens.metrics import bootstrap_metric_intervals, choose_cost_threshold, evaluate_scores
from fraudlens.models.factory import (
    build_isolation_forest,
    build_reconstruction_model,
    build_supervised_models,
)


def _model_scores(model, X: pd.DataFrame) -> np.ndarray:
    if hasattr(model, "predict_proba"):
        return np.asarray(model.predict_proba(X)[:, 1], dtype=float)
    if hasattr(model, "decision_function"):
        return -np.asarray(model.decision_function(X), dtype=float)
    raise TypeError(f"Model {type(model).__name__} does not expose a supported score method.")


def _package_version(package: str) -> str | None:
    try:
        return version(package)
    except PackageNotFoundError:
        return None


def _split_window(split, time_column: str = "Time") -> dict:
    result = {}
    for name, X in (("train", split.X_train), ("validation", split.X_valid), ("test", split.X_test)):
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

    clean, profile = validate_binary_dataset(frame, target_column, exclude_columns=exclude_columns)
    split = split_dataset(
        clean,
        list(profile.feature_columns),
        profile.target_column,
        random_state=random_state,
    )
    if split.y_train.nunique() != 2:
        raise ValueError("The training partition must contain both classes.")

    fitted: dict[str, object] = {}
    result_rows: list[dict] = []
    validation_scores: dict[str, np.ndarray] = {}
    thresholds: dict[str, float] = {}
    metrics_by_model: dict[str, dict] = {}
    test_scores: dict[str, np.ndarray] = {}
    validation_quantiles: dict[str, list[float]] = {}
    confidence_intervals: dict[str, dict] = {}
    y_train = split.y_train
    bootstrap_seed = random_state + 1000

    def evaluate_candidate(name: str, valid_scores, test_values, threshold: float) -> None:
        test_metrics = evaluate_scores(
            split.y_test,
            test_values,
            threshold,
            false_positive_cost,
            false_negative_cost,
        )
        intervals = (
            bootstrap_metric_intervals(
                split.y_test,
                test_values,
                threshold,
                false_positive_cost,
                false_negative_cost,
                n_bootstrap=bootstrap_replicates,
                random_state=bootstrap_seed,
            )
            if bootstrap_replicates
            else {}
        )
        validation_scores[name] = np.asarray(valid_scores, dtype=float)
        test_scores[name] = np.asarray(test_values, dtype=float)
        thresholds[name] = float(threshold)
        metrics_by_model[name] = test_metrics
        confidence_intervals[name] = intervals
        validation_quantiles[name] = [
            float(x) for x in np.quantile(valid_scores, [0.50, 0.90, 0.99])
        ]
        result_rows.append(
            {"model": name, **test_metrics, "confidence_intervals": intervals}
        )

    candidates = build_supervised_models(y_train, random_state=random_state)
    for name, model in candidates.items():
        model.fit(split.X_train, y_train)
        valid_scores = _model_scores(model, split.X_valid)
        threshold, _ = choose_cost_threshold(
            split.y_valid,
            valid_scores,
            false_positive_cost,
            false_negative_cost,
            review_capacity,
        )
        model_test_scores = _model_scores(model, split.X_test)
        fitted[name] = model
        evaluate_candidate(name, valid_scores, model_test_scores, threshold)

    # Unsupervised models are trained only on transactions labelled legitimate in the training window.
    legitimate_train = split.X_train.loc[y_train == 0]
    if len(legitimate_train) < 100:
        raise ValueError("Too few legitimate training rows for anomaly-detection baselines.")

    train_fraud_rate = float(y_train.mean())
    isolation = build_isolation_forest(
        contamination=min(max(train_fraud_rate, 0.001), 0.5), random_state=random_state
    )
    isolation.fit(legitimate_train)
    isolation_valid = -isolation.decision_function(split.X_valid)
    isolation_threshold, _ = choose_cost_threshold(
        split.y_valid,
        isolation_valid,
        false_positive_cost,
        false_negative_cost,
        review_capacity,
    )
    isolation_test = -isolation.decision_function(split.X_test)
    fitted["isolation_forest"] = isolation
    evaluate_candidate("isolation_forest", isolation_valid, isolation_test, isolation_threshold)

    if include_autoencoder:
        autoencoder = build_reconstruction_model(random_state=random_state)
        autoencoder.fit(legitimate_train)
        ae_valid = autoencoder.reconstruction_error(split.X_valid)
        ae_threshold, _ = choose_cost_threshold(
            split.y_valid,
            ae_valid,
            false_positive_cost,
            false_negative_cost,
            review_capacity,
        )
        ae_test = autoencoder.reconstruction_error(split.X_test)
        fitted["mlp_autoencoder"] = autoencoder
        evaluate_candidate("mlp_autoencoder", ae_valid, ae_test, ae_threshold)

    # Select the champion by validation operating cost, not by test performance.
    validation_costs = {}
    for name, values in validation_scores.items():
        _, val_metrics = choose_cost_threshold(
            split.y_valid,
            values,
            false_positive_cost,
            false_negative_cost,
            review_capacity,
        )
        validation_costs[name] = float(val_metrics["estimated_operating_cost"])
    champion = min(validation_costs, key=validation_costs.get)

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
        "shap": _package_version("shap"),
        "flask": _package_version("flask"),
        "sqlalchemy": _package_version("SQLAlchemy"),
        "joblib": _package_version("joblib"),
    }
    training_manifest = {
        "training_run_id": uuid.uuid4().hex,
        "created_at": created_at,
        "source_filename": Path(source_path).name if source_path is not None else None,
        "source_file_sha256": _file_sha256(source_path),
        "canonical_dataset_sha256": dataset_sha256,
        "row_count": int(len(clean)),
        "class_counts": {
            "train": _class_counts(split.y_train),
            "validation": _class_counts(split.y_valid),
            "test": _class_counts(split.y_test),
        },
        "target_column": profile.target_column,
        "feature_columns": list(profile.feature_columns),
        "feature_schema_version": feature_schema_version.strip(),
        "split_strategy": split.strategy,
        "split_boundaries": _split_window(split),
        "random_state": int(random_state),
        "bootstrap": {
            "method": "stratified_row_percentile_bootstrap",
            "replicates": int(bootstrap_replicates),
            "random_state": int(bootstrap_seed),
            "confidence_level": 0.95,
        },
        "cost_assumptions": {
            "false_positive_cost": float(false_positive_cost),
            "false_negative_cost": float(false_negative_cost),
            "review_capacity": review_capacity,
        },
        "model_parameters": {name: _describe_model(model) for name, model in fitted.items()},
        "runtime_versions": runtime_versions,
        "limitations": [
            "Bootstrap intervals condition on the observed test class counts.",
            "Row bootstrap does not account for temporal or entity-level dependence.",
            "Cost inputs are illustrative assumptions unless externally validated.",
        ],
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
        "test_metrics": metrics_by_model,
        "test_confidence_intervals": confidence_intervals,
    }
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, out)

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
        "models": result_rows,
        "thresholds": thresholds,
        "training_manifest": training_manifest,
        "note": (
            "Thresholds were optimized on validation data. Test metrics are a one-time holdout estimate. "
            "Bootstrap intervals are stratified row-bootstrap diagnostics and do not account for temporal "
            "or entity-level dependence."
        ),
    }
    report_path = out.with_name("training_report.json")
    report_path.write_text(json.dumps(report, indent=2, default=list), encoding="utf-8")
    manifest_path = out.with_name("training_manifest.json")
    manifest_path.write_text(json.dumps(training_manifest, indent=2, default=list), encoding="utf-8")
    return report
