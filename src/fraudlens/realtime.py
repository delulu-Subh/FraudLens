"""Single-transaction scoring helpers used by the real-time ingestion API."""

from __future__ import annotations

import math
import re
from typing import Any

import pandas as pd

from fraudlens.scoring import score_dataframe

TRANSACTION_REF_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}$")


class TransactionValidationError(ValueError):
    """Raised when an incoming event violates the model feature contract."""


def validate_transaction_payload(body: Any, feature_columns: list[str]) -> tuple[str, dict, str, str | None]:
    if not isinstance(body, dict):
        raise TransactionValidationError("Request body must be a JSON object.")
    transaction_ref = str(body.get("transaction_id", "")).strip()
    if not TRANSACTION_REF_PATTERN.fullmatch(transaction_ref):
        raise TransactionValidationError(
            "transaction_id is required and must be 1-120 safe characters (letters, numbers, . _ : -)."
        )
    features = body.get("features")
    if not isinstance(features, dict):
        raise TransactionValidationError("features must be an object containing the trained model inputs.")
    missing = [column for column in feature_columns if column not in features]
    if missing:
        raise TransactionValidationError(f"Missing required model features: {missing}")

    normalized: dict[str, float] = {}
    for column in feature_columns:
        try:
            value = float(features[column])
        except (TypeError, ValueError):
            raise TransactionValidationError(f"Feature {column!r} must be numeric.") from None
        if not math.isfinite(value):
            raise TransactionValidationError(f"Feature {column!r} must be finite.")
        normalized[column] = value

    source = str(body.get("source", "api")).strip()[:80] or "api"
    scenario_value = body.get("scenario")
    scenario = str(scenario_value).strip()[:80] if scenario_value is not None else None
    return transaction_ref, normalized, source, scenario


def score_transaction(features: dict[str, float], bundle: dict, model_name: str | None = None) -> dict:
    frame = pd.DataFrame([features], columns=bundle["feature_columns"])
    scored = score_dataframe(frame, bundle, model_name=model_name)
    row = scored.iloc[0]
    return {
        "model_name": str(row["model_name"]),
        "model_score": float(row["model_score"]),
        "risk_percentile": float(row["risk_percentile"]),
        "risk_tier": str(row["risk_tier"]),
        "decision_threshold": float(row["decision_threshold"]),
        "payload": features,
    }
