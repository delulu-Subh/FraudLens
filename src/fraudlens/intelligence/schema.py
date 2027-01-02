"""Canonical, privacy-conscious transaction-network input validation."""
from __future__ import annotations

import re

import numpy as np
import pandas as pd


REQUIRED_COLUMNS = ("transaction_id", "event_time", "source_account", "destination_account", "amount")
OPTIONAL_COLUMNS = ("currency", "source_country", "destination_country", "source_entity_id", "destination_entity_id")
_FORBIDDEN_COLUMN_PARTS = ("card_number", "pan", "cvv", "cvc", "pin", "track_data", "password", "secret", "social_security", "ssn")

def normalize_transactions(frame: pd.DataFrame, *, max_rows: int = 100_000) -> pd.DataFrame:
    """Validate a ledger; event timestamps must be timezone-aware.

    Account/entity references should be pseudonymous identifiers, not names,
    raw account numbers, PANs, or other direct identifiers.
    """
    if not isinstance(frame, pd.DataFrame):
        raise TypeError("Transactions must be supplied as a pandas DataFrame.")
    if frame.empty:
        raise ValueError("The transaction dataset is empty.")
    if len(frame) > max_rows:
        raise ValueError(f"Dataset exceeds the configured limit of {max_rows:,} rows.")
    if len(frame.columns) > 256:
        raise ValueError("Dataset exceeds the maximum of 256 columns.")
    for column in frame.columns:
        name = re.sub(r"[^a-z0-9]+", "_", str(column).strip().lower()).strip("_")
        if any(part in name for part in _FORBIDDEN_COLUMN_PARTS):
            raise ValueError("Sensitive payment or personal-secret fields are not accepted. Remove card, PIN, CVV, password and similar fields before import.")
    missing = [column for column in REQUIRED_COLUMNS if column not in frame.columns]
    if missing:
        raise ValueError("Missing required transaction columns: " + ", ".join(missing))
    selected = [*REQUIRED_COLUMNS, *[c for c in OPTIONAL_COLUMNS if c in frame.columns]]
    result = frame.loc[:, selected].copy()
    for column in ("transaction_id", "source_account", "destination_account"):
        values = result[column].astype("string").str.strip()
        if values.isna().any() or values.eq("").any():
            raise ValueError(f"{column} contains missing or blank identifiers.")
        if values.str.len().gt(128 if column != "transaction_id" else 120).any():
            raise ValueError(f"{column} values exceed the permitted length.")
        result[column] = values
    if result["transaction_id"].duplicated().any():
        raise ValueError("transaction_id values must be unique within an investigation.")
    raw_times = result["event_time"]
    parsed = pd.to_datetime(raw_times, errors="coerce", utc=True)
    if parsed.isna().any():
        raise ValueError("event_time contains an invalid timestamp.")
    for value in raw_times:
        try:
            stamp = pd.Timestamp(value)
        except (TypeError, ValueError):
            raise ValueError("event_time contains an invalid timestamp.") from None
        if stamp.tzinfo is None:
            raise ValueError("Every event_time must include a timezone offset; local-naive timestamps are ambiguous.")
    result["event_time"] = parsed
    result["amount"] = pd.to_numeric(result["amount"], errors="coerce")
    amounts = result["amount"].to_numpy(dtype=float)
    if not np.isfinite(amounts).all() or (amounts <= 0).any():
        raise ValueError("amount must contain finite positive numeric values.")
    for column in OPTIONAL_COLUMNS:
        if column not in result:
            result[column] = pd.NA
    for column in ("source_entity_id", "destination_entity_id"):
        values = result[column].astype("string").str.strip().replace("", pd.NA)
        if values.dropna().str.len().gt(128).any():
            raise ValueError(f"{column} values must be at most 128 characters.")
        result[column] = values
    result["currency"] = result["currency"].astype("string").str.strip().str.upper().replace("", pd.NA).fillna("UNKNOWN")
    if result["currency"].str.len().gt(12).any():
        raise ValueError("currency values must be at most 12 characters.")
    for column in ("source_country", "destination_country"):
        result[column] = result[column].astype("string").str.strip().str.upper().replace("", pd.NA)
        if result[column].dropna().str.len().gt(3).any():
            raise ValueError(f"{column} must use short country codes, preferably ISO 3166-1 alpha-2.")
    if result["source_country"].notna().ne(result["destination_country"].notna()).any():
        raise ValueError("source_country and destination_country must either both be supplied or both be blank.")
    return result.sort_values(["event_time", "transaction_id"], kind="mergesort").reset_index(drop=True)
