"""Transaction envelope validation and scoring helpers."""

from __future__ import annotations

import math
import re
from datetime import datetime
from typing import Any

import pandas as pd

from fraudlens.data.sensitive import reject_prohibited_sensitive_columns
from fraudlens.scoring import score_dataframe

TRANSACTION_REF_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,59}$")
SCHEMA_VERSION_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")


class TransactionValidationError(ValueError):
    """Raised when a transaction envelope violates the ingestion contract."""


def validate_transaction_envelope(body: Any) -> tuple[str, str, str, dict, str | None]:
    """Validate producer-supplied transaction facts and event-time metadata."""
    if not isinstance(body, dict):
        raise TransactionValidationError("Request body must be a JSON object.")
    allowed = {"transaction_id", "event_time", "schema_version", "facts", "features", "scenario"}
    if set(body) - allowed:
        raise TransactionValidationError("Request contains unexpected fields.")
    transaction_ref = str(body.get("transaction_id", "")).strip()
    if not TRANSACTION_REF_PATTERN.fullmatch(transaction_ref):
        raise TransactionValidationError("transaction_id is required and must be at most 60 safe characters.")
    event_time = body.get("event_time")
    if not isinstance(event_time, str):
        raise TransactionValidationError("event_time must be an ISO-8601 timestamp with timezone.")
    try:
        parsed_time = datetime.fromisoformat(event_time.replace("Z", "+00:00"))
    except ValueError:
        raise TransactionValidationError("event_time must be an ISO-8601 timestamp with timezone.") from None
    if parsed_time.tzinfo is None or parsed_time.utcoffset() is None:
        raise TransactionValidationError("event_time must include an explicit timezone.")
    schema_version = body.get("schema_version")
    if not isinstance(schema_version, str) or not SCHEMA_VERSION_PATTERN.fullmatch(schema_version):
        raise TransactionValidationError("schema_version is required and must be a short version identifier.")
    facts = body.get("facts", {})
    if not isinstance(facts, dict) or len(facts) > 128:
        raise TransactionValidationError("facts must be an object with at most 128 fields.")
    try:
        reject_prohibited_sensitive_columns(facts.keys())
    except ValueError:
        raise TransactionValidationError("Transaction contains prohibited payment/authentication fields.") from None

    if "features" in body:
        if facts:
            raise TransactionValidationError("Send facts or a development feature vector, not both.")
        features = body["features"]
        if not isinstance(features, dict):
            raise TransactionValidationError("features must be an object.")
        facts = {"_development_features": features}
    scenario_value = body.get("scenario")
    scenario = str(scenario_value).strip()[:80] if scenario_value is not None else None
    return transaction_ref, parsed_time.isoformat(), schema_version, facts, scenario


def validate_provider_features(features: Any, feature_columns: list[str]) -> dict[str, float]:
    if not isinstance(features, dict):
        raise TransactionValidationError("Feature provider returned invalid features.")
    if set(features) != set(feature_columns):
        raise TransactionValidationError("Feature provider result does not match the approved model schema.")
    normalized: dict[str, float] = {}
    for column in feature_columns:
        try:
            value = float(features[column])
        except (TypeError, ValueError):
            raise TransactionValidationError("Feature provider returned non-numeric values.") from None
        if not math.isfinite(value):
            raise TransactionValidationError("Feature provider returned non-finite values.")
        normalized[column] = value
    return normalized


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
        "score_kind": str(row["score_kind"]),
        "payload": features,
    }


def scoped_transaction_reference(tenant_id: int, producer_id: str, client_reference: str) -> str:
    """Namespace an external event identifier by tenant and producer."""
    if not isinstance(tenant_id, int) or tenant_id < 1:
        raise TransactionValidationError("Invalid tenant context.")
    if not re.fullmatch(r"[a-f0-9]{16}", producer_id):
        raise TransactionValidationError("Invalid producer context.")
    return f"t{tenant_id}:p{producer_id}:{client_reference}"
