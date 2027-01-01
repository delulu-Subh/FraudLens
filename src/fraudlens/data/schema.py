"""Input schema validation for transaction datasets."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

import numpy as np
import pandas as pd

from fraudlens.data.sensitive import reject_prohibited_sensitive_columns

TARGET_ALIASES = ("class", "fraud", "is_fraud", "target", "label", "isfraud")
IGNORED_FEATURES = {"id", "transaction_id", "transactionid", "unnamed: 0"}


@dataclass(frozen=True)
class DatasetProfile:
    rows: int
    columns: int
    target_column: str
    fraud_count: int
    legitimate_count: int
    fraud_rate: float
    missing_cells: int
    duplicate_rows: int
    feature_columns: tuple[str, ...]


def resolve_target_column(frame: pd.DataFrame, requested: str | None = None) -> str:
    if requested:
        if requested not in frame.columns:
            raise ValueError(f"Target column {requested!r} does not exist. Available: {list(frame.columns)}")
        return requested
    by_lower = {str(column).strip().lower(): str(column) for column in frame.columns}
    for alias in TARGET_ALIASES:
        if alias in by_lower:
            return by_lower[alias]
    raise ValueError(
        "Could not identify the binary fraud target. Pass --target-column explicitly; "
        f"known names are {', '.join(TARGET_ALIASES)}."
    )


def infer_feature_columns(
    frame: pd.DataFrame,
    target_column: str,
    requested: Iterable[str] | None = None,
    exclude_columns: Iterable[str] | None = None,
) -> list[str]:
    reject_prohibited_sensitive_columns(frame.columns)
    requested_exclusions = set(exclude_columns or [])
    unknown_exclusions = sorted(requested_exclusions - set(frame.columns))
    if unknown_exclusions:
        raise ValueError(f"Requested exclusion columns are missing: {unknown_exclusions}")
    excluded = {target_column}
    excluded.update(c for c in frame.columns if str(c).strip().lower() in IGNORED_FEATURES)
    excluded.update(c for c in frame.columns if str(c).strip().lower() in TARGET_ALIASES)
    excluded.update(requested_exclusions)
    candidates = list(requested) if requested is not None else [c for c in frame.columns if c not in excluded]
    missing = [c for c in candidates if c not in frame.columns]
    if missing:
        raise ValueError(f"Requested feature columns are missing: {missing}")
    candidates = [c for c in candidates if c not in excluded]
    non_numeric = [c for c in candidates if not pd.api.types.is_numeric_dtype(frame[c])]
    if non_numeric:
        raise ValueError(
            "This baseline currently requires numeric features. Encode or explicitly remove these "
            f"columns before training: {non_numeric}"
        )
    if not candidates:
        raise ValueError("No usable feature columns remain after excluding target and identifiers.")
    return candidates


def validate_binary_dataset(
    frame: pd.DataFrame,
    target_column: str | None = None,
    feature_columns: Iterable[str] | None = None,
    exclude_columns: Iterable[str] | None = None,
) -> tuple[pd.DataFrame, DatasetProfile]:
    if frame.empty:
        raise ValueError("The input dataset is empty.")
    target = resolve_target_column(frame, target_column)
    clean = frame.copy()
    clean[target] = pd.to_numeric(clean[target], errors="coerce")
    if clean[target].isna().any():
        raise ValueError(f"Target column {target!r} contains missing or non-numeric labels.")
    labels = set(clean[target].unique().tolist())
    if not labels.issubset({0, 1, 0.0, 1.0}) or len(labels) != 2:
        raise ValueError(f"Expected both binary labels 0 and 1; found {sorted(labels)}")
    clean[target] = clean[target].astype("int8")
    features = infer_feature_columns(clean, target, feature_columns, exclude_columns)
    for column in features:
        clean[column] = pd.to_numeric(clean[column], errors="coerce")
    if clean[features].isna().any().any():
        missing_columns = clean[features].columns[clean[features].isna().any()].tolist()
        raise ValueError(
            "Feature data contains missing/non-numeric values. Add an explicit imputation policy "
            f"before training. Affected columns: {missing_columns}"
        )
    if not np.isfinite(clean[features].to_numpy(dtype=float)).all():
        raise ValueError("Feature data contains infinite values; clean them before training.")
    fraud_count = int(clean[target].sum())
    legitimate_count = int(len(clean) - fraud_count)
    if fraud_count < 10:
        raise ValueError(f"Only {fraud_count} fraud examples found; at least 10 are required for this split strategy.")
    profile = DatasetProfile(
        rows=len(clean),
        columns=len(clean.columns),
        target_column=target,
        fraud_count=fraud_count,
        legitimate_count=legitimate_count,
        fraud_rate=fraud_count / len(clean),
        missing_cells=int(frame.isna().sum().sum()),
        duplicate_rows=int(frame.duplicated().sum()),
        feature_columns=tuple(features),
    )
    return clean, profile
