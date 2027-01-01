"""End-to-end baseline training with validation-only threshold selection."""

from __future__ import annotations

import hashlib
import json
import platform
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from fraudlens.data.schema import validate_binary_dataset
from fraudlens.data.split import split_dataset
from fraudlens.metrics import choose_cost_threshold, evaluate_scores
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


def train_and_evaluate(
    frame: pd.DataFrame,
    output_path: str | Path,
    target_column: str | None = None,
    false_positive_cost: float = 5.0,
    false_negative_cost: float = 500.0,
    review_capacity: int | None = None,
    include_autoencoder: bool = True,
    exclude_columns: list[str] | None = None,
    feature_schema_version: str = "legacy-pca-v1",
) -> dict:
    if not isinstance(feature_schema_version, str) or not feature_schema_version.strip() or len(feature_schema_version) > 32:
        raise ValueError("feature_schema_version must be a non-empty version string of at most 32 characters.")
    clean, profile = validate_binary_dataset(
        frame, target_column, exclude_columns=exclude_columns
    )
    split = split_dataset(clean, list(profile.feature_columns), profile.target_column)
    if split.y_train.nunique() != 2:
        raise ValueError("The training partition must contain both classes.")

    fitted: dict[str, object] = {}
    result_rows: list[dict] = []
    validation_scores: dict[str, np.ndarray] = {}
    thresholds: dict[str, float] = {}
    metrics_by_model: dict[str, dict] = {}
    test_scores: dict[str, np.ndarray] = {}
    validation_quantiles: dict[str, list[float]] = {}
    y_train = split.y_train

    candidates = build_supervised_models(y_train)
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
        test_scores[name] = model_test_scores
        test_metrics = evaluate_scores(
            split.y_test,
            model_test_scores,
            threshold,
            false_positive_cost,
            false_negative_cost,
        )
        fitted[name] = model
        validation_scores[name] = valid_scores
        thresholds[name] = threshold
        metrics_by_model[name] = test_metrics
        validation_quantiles[name] = [float(x) for x in np.quantile(valid_scores, [0.50, 0.90, 0.99])]
        result_rows.append({"model": name, **test_metrics})

    # Unsupervised models are trained only on transactions labelled legitimate in the training window.
    legitimate_train = split.X_train.loc[y_train == 0]
    if len(legitimate_train) < 100:
        raise ValueError("Too few legitimate training rows for anomaly-detection baselines.")

    train_fraud_rate = float(y_train.mean())
    isolation = build_isolation_forest(contamination=min(max(train_fraud_rate, 0.001), 0.5))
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
    test_scores["isolation_forest"] = np.asarray(isolation_test, dtype=float)
    isolation_metrics = evaluate_scores(
        split.y_test, isolation_test, isolation_threshold, false_positive_cost, false_negative_cost
    )
    fitted["isolation_forest"] = isolation
    validation_scores["isolation_forest"] = isolation_valid
    thresholds["isolation_forest"] = isolation_threshold
    metrics_by_model["isolation_forest"] = isolation_metrics
    validation_quantiles["isolation_forest"] = [
        float(x) for x in np.quantile(isolation_valid, [0.50, 0.90, 0.99])
    ]
    result_rows.append({"model": "isolation_forest", **isolation_metrics})

    if include_autoencoder:
        autoencoder = build_reconstruction_model()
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
        test_scores["mlp_autoencoder"] = np.asarray(ae_test, dtype=float)
        ae_metrics = evaluate_scores(
            split.y_test, ae_test, ae_threshold, false_positive_cost, false_negative_cost
        )
        fitted["mlp_autoencoder"] = autoencoder
        validation_scores["mlp_autoencoder"] = ae_valid
        thresholds["mlp_autoencoder"] = ae_threshold
        metrics_by_model["mlp_autoencoder"] = ae_metrics
        validation_quantiles["mlp_autoencoder"] = [
            float(x) for x in np.quantile(ae_valid, [0.50, 0.90, 0.99])
        ]
        result_rows.append({"model": "mlp_autoencoder", **ae_metrics})

    # Select the champion by the validation operating cost, not by test performance.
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

    bundle = {
        "format_version": 1,
        "created_at": datetime.now(UTC).isoformat(),
        "dataset_sha256": hashlib.sha256(
            pd.util.hash_pandas_object(clean, index=True).to_numpy().tobytes()
        ).hexdigest(),
        "runtime_versions": {
            "python": platform.python_version(),
            "numpy": _package_version("numpy"),
            "pandas": _package_version("pandas"),
            "scikit_learn": _package_version("scikit-learn"),
            "xgboost": _package_version("xgboost"),
            "shap": _package_version("shap"),
        },
        "split_boundaries": _split_window(split),
        "test_labels": split.y_test.to_numpy(dtype=int),
        "test_scores": test_scores,
        "champion": champion,
        "models": fitted,
        "feature_columns": list(profile.feature_columns),
        "feature_schema_version": feature_schema_version.strip(),
        "background_features": split.X_train.sample(min(100, len(split.X_train)), random_state=42).copy(),
        "target_column": profile.target_column,
        "thresholds": thresholds,
        "validation_quantiles": validation_quantiles,
        "validation_scores": {
            name: np.asarray(values, dtype=float) for name, values in validation_scores.items()
        },
        "split_strategy": split.strategy,
        "dataset_profile": profile.__dict__,
        "cost_assumptions": {
            "false_positive_cost": float(false_positive_cost),
            "false_negative_cost": float(false_negative_cost),
            "review_capacity": review_capacity,
        },
        "validation_operating_costs": validation_costs,
        "test_metrics": metrics_by_model,
    }
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, out)

    report = {
        "created_at": bundle["created_at"],
        "champion": champion,
        "split_strategy": split.strategy,
        "split_boundaries": bundle["split_boundaries"],
        "dataset_sha256": bundle["dataset_sha256"],
        "runtime_versions": bundle["runtime_versions"],
        "dataset_profile": profile.__dict__,
        "validation_operating_costs": validation_costs,
        "models": result_rows,
        "thresholds": thresholds,
        "note": "Thresholds were optimized on validation data. Test metrics are a one-time holdout estimate.",
    }
    report_path = out.with_name("training_report.json")
    report_path.write_text(json.dumps(report, indent=2, default=list), encoding="utf-8")
    return report
