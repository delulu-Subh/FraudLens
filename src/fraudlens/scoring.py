"""Load a trained bundle and produce ranked investigation candidates."""

from __future__ import annotations

import io
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from fraudlens.artifact_security import read_verified_model_artifact
from fraudlens.data.sensitive import reject_prohibited_sensitive_columns
from fraudlens.models.calibration import apply_score_calibrator


def load_bundle(
    path: str | Path,
    *,
    public_key_file: str | Path | None = None,
    require_signature: bool = False,
) -> dict:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Model bundle not found: {file_path}. Run fraudlens train first.")
    if require_signature:
        if public_key_file is None:
            raise ValueError("Model verification key is required.")
        verified_bytes = read_verified_model_artifact(file_path, public_key_file)
        # Deserialize the same immutable in-memory bytes that passed signature verification.
        bundle = joblib.load(io.BytesIO(verified_bytes))  # nosec B301 - verified Ed25519 bytes only.
    else:
        # Local research artifacts are trusted workspace files, not user uploads.
        bundle = joblib.load(file_path)  # nosec B301 - local development artifact path only.
    if not isinstance(bundle, dict) or bundle.get("format_version") != 1:
        raise ValueError("Unsupported or invalid model bundle format.")
    required = {"champion", "models", "feature_columns", "thresholds", "validation_scores"}
    if not required.issubset(bundle):
        raise ValueError("Model bundle is missing required fields.")
    features = bundle["feature_columns"]
    if not isinstance(features, (list, tuple)) or not features:
        raise ValueError("Model bundle must declare a non-empty feature schema.")
    if not all(isinstance(name, str) and name for name in features):
        raise ValueError("Model bundle feature names must be non-empty strings.")
    reject_prohibited_sensitive_columns(features)
    if bundle["champion"] not in bundle["models"]:
        raise ValueError("Model bundle champion is not present in the model registry.")
    return bundle


def _raw_scores(model, model_name: str, X: pd.DataFrame) -> np.ndarray:
    if model_name == "mlp_autoencoder":
        values = np.asarray(model.reconstruction_error(X), dtype=float)
    elif model_name == "isolation_forest":
        values = -np.asarray(model.decision_function(X), dtype=float)
    elif hasattr(model, "predict_proba"):
        values = np.asarray(model.predict_proba(X)[:, 1], dtype=float)
    elif hasattr(model, "decision_function"):
        # Binary classifier margins point toward the positive class; do not invert them.
        values = np.asarray(model.decision_function(X), dtype=float)
    else:
        raise TypeError(
            f"Model {type(model).__name__} does not expose a supported score method."
        )
    if values.ndim != 1 or len(values) != len(X) or not np.isfinite(values).all():
        raise ValueError("Model returned an invalid raw score vector.")
    return values


def score_dataframe(
    frame: pd.DataFrame,
    bundle: dict,
    model_name: str | None = None,
) -> pd.DataFrame:
    reject_prohibited_sensitive_columns(frame.columns)
    reject_prohibited_sensitive_columns(bundle["feature_columns"])
    chosen = model_name or bundle["champion"]
    if chosen not in bundle["models"]:
        raise ValueError(f"Unknown model {chosen!r}. Available: {list(bundle['models'])}")
    features = bundle["feature_columns"]
    missing = [name for name in features if name not in frame.columns]
    if missing:
        raise ValueError(f"Scoring data is missing required features: {missing}")
    X = frame[features].copy()
    for column in features:
        X[column] = pd.to_numeric(X[column], errors="coerce")
    if X.isna().any().any() or not np.isfinite(X.to_numpy(dtype=float)).all():
        raise ValueError("Scoring features contain missing, non-numeric, or infinite values.")

    raw_scores = _raw_scores(bundle["models"][chosen], chosen, X)
    calibrator = bundle.get("calibrators", {}).get(chosen)
    scores = apply_score_calibrator(calibrator, raw_scores) if calibrator is not None else raw_scores
    reference = np.sort(np.asarray(bundle["validation_scores"][chosen], dtype=float))
    percentile = np.searchsorted(reference, scores, side="right") / max(len(reference), 1) * 100
    threshold = float(bundle["thresholds"][chosen])
    _, q90, _ = bundle["validation_quantiles"][chosen]
    tiers = np.where(scores >= threshold, "HIGH", np.where(scores >= q90, "MEDIUM", "LOW"))
    target_column = bundle.get("target_column")
    result = frame.drop(columns=[target_column], errors="ignore").copy() if target_column else frame.copy()
    result["model_name"] = chosen
    result["model_score"] = scores
    result["raw_model_score"] = raw_scores
    result["score_kind"] = (
        "calibrated_fraud_probability" if calibrator is not None else "uncalibrated_model_score"
    )
    if calibrator is not None:
        result["fraud_probability"] = scores
    result["risk_percentile"] = np.round(percentile, 2)
    result["risk_tier"] = tiers
    result["decision_threshold"] = threshold
    result["rank"] = pd.Series(scores).rank(method="first", ascending=False).astype(int).to_numpy()
    result = result.sort_values("model_score", ascending=False, kind="mergesort").reset_index(drop=True)
    return result
