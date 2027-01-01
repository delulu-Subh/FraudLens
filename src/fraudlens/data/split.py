"""Leakage-aware single and expanding-window chronological data splits."""

from __future__ import annotations

import math
from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split


@dataclass(frozen=True)
class DataSplit:
    X_train: pd.DataFrame
    X_calibration: pd.DataFrame
    X_valid: pd.DataFrame
    X_test: pd.DataFrame
    y_train: pd.Series
    y_calibration: pd.Series
    y_valid: pd.Series
    y_test: pd.Series
    strategy: str
    time_ranges: dict[str, dict[str, object]] | None = None


def _time_value(value):
    if isinstance(value, np.generic):
        value = value.item()
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return value


def _make_split(train, calibration, valid, test, feature_columns, target_column, strategy, time_column=None):
    partitions = (("train", train), ("calibration", calibration), ("validation", valid), ("test", test))
    for label, part in partitions:
        if part[target_column].nunique() != 2:
            raise ValueError(
                f"The {label} partition does not contain both classes. "
                "Use a different split design or a dataset with more fraud observations per period."
            )
    time_ranges = None
    if time_column and time_column in train.columns:
        time_ranges = {
            name: {"time_min": _time_value(part[time_column].min()), "time_max": _time_value(part[time_column].max())}
            for name, part in partitions
        }
    return DataSplit(
        X_train=train[feature_columns].copy(),
        X_calibration=calibration[feature_columns].copy(),
        X_valid=valid[feature_columns].copy(),
        X_test=test[feature_columns].copy(),
        y_train=train[target_column].copy(),
        y_calibration=calibration[target_column].copy(),
        y_valid=valid[target_column].copy(),
        y_test=test[target_column].copy(),
        strategy=strategy,
        time_ranges=time_ranges,
    )


def split_dataset(
    frame: pd.DataFrame,
    feature_columns: list[str],
    target_column: str,
    time_column: str | None = "Time",
    train_fraction: float = 0.50,
    calibration_fraction: float = 0.10,
    valid_fraction: float = 0.20,
    random_state: int = 42,
) -> DataSplit:
    fractions = (train_fraction, calibration_fraction, valid_fraction)
    if not (
        0.30 <= train_fraction < 0.85
        and 0.05 <= calibration_fraction < 0.30
        and 0.05 <= valid_fraction < 0.40
        and sum(fractions) < 1.0
    ):
        raise ValueError(
            "Invalid split fractions; training, calibration and validation must each be "
            "non-empty and leave a positive final test fraction."
        )
    if time_column and time_column in frame.columns:
        if frame[time_column].isna().any():
            raise ValueError(f"Time column {time_column!r} contains missing values.")
        ordered = frame.sort_values(time_column, kind="mergesort").reset_index(drop=True)
        n = len(ordered)
        times = ordered[time_column].to_numpy()
        train_end = int(n * train_fraction)
        while 0 < train_end < n and times[train_end - 1] == times[train_end]:
            train_end += 1
        calibration_end = max(int(n * (train_fraction + calibration_fraction)), train_end + 1)
        while 0 < calibration_end < n and times[calibration_end - 1] == times[calibration_end]:
            calibration_end += 1
        valid_end = max(
            int(n * (train_fraction + calibration_fraction + valid_fraction)),
            calibration_end + 1,
        )
        while 0 < valid_end < n and times[valid_end - 1] == times[valid_end]:
            valid_end += 1
        if not (0 < train_end < calibration_end < valid_end < n):
            raise ValueError(
                "Could not form non-empty chronological training, calibration, validation and "
                "test partitions without splitting equal timestamps. Use a timestamp with "
                "finer granularity or revise the split fractions."
            )
        train, calibration, valid, test = (
            ordered.iloc[:train_end],
            ordered.iloc[train_end:calibration_end],
            ordered.iloc[calibration_end:valid_end],
            ordered.iloc[valid_end:],
        )
        strategy = f"chronological:{time_column}:timestamp_groups_kept_together"
        return _make_split(
            train, calibration, valid, test, feature_columns, target_column, strategy, time_column
        )

    train, remainder = train_test_split(
        frame, test_size=1 - train_fraction, stratify=frame[target_column], random_state=random_state
    )
    relative_calibration = calibration_fraction / (1 - train_fraction)
    calibration, remainder = train_test_split(
        remainder,
        test_size=1 - relative_calibration,
        stratify=remainder[target_column],
        random_state=random_state,
    )
    relative_valid = valid_fraction / (1 - train_fraction - calibration_fraction)
    valid, test = train_test_split(
        remainder,
        test_size=1 - relative_valid,
        stratify=remainder[target_column],
        random_state=random_state,
    )
    return _make_split(
        train,
        calibration,
        valid,
        test,
        feature_columns,
        target_column,
        "stratified_random_fallback_no_time_column",
    )


def rolling_origin_splits(
    frame: pd.DataFrame,
    feature_columns: list[str],
    target_column: str,
    *,
    time_column: str = "Time",
    n_splits: int = 3,
    min_train_fraction: float = 0.50,
) -> list[DataSplit]:
    """Create expanding-window folds with separate calibration, validation and test blocks."""
    if n_splits < 2:
        raise ValueError("n_splits must be at least 2 for a stability backtest.")
    if not 0.2 <= min_train_fraction < 0.8:
        raise ValueError("min_train_fraction must be between 0.20 and 0.80.")
    if time_column not in frame.columns:
        raise ValueError(
            f"Walk-forward backtesting requires a chronological column named {time_column!r}; "
            "randomly split datasets are not accepted."
        )
    if frame[time_column].isna().any():
        raise ValueError(f"Time column {time_column!r} contains missing values.")

    ordered = frame.sort_values(time_column, kind="mergesort").reset_index(drop=True)
    group_codes, unique_times = pd.factorize(ordered[time_column], sort=False)
    group_count = len(unique_times)
    initial_train_groups = max(1, math.floor(group_count * min_train_fraction))
    block_groups = (group_count - initial_train_groups) // (n_splits * 3)
    if block_groups < 1:
        raise ValueError(
            "Not enough distinct timestamps for the requested folds and separate calibration, "
            "validation and test blocks."
        )

    def row_boundary(group_end: int) -> int:
        return int(np.searchsorted(group_codes, group_end, side="left"))

    folds: list[DataSplit] = []
    for fold_index in range(n_splits):
        train_group_end = initial_train_groups + fold_index * 3 * block_groups
        calibration_group_end = train_group_end + block_groups
        valid_group_end = calibration_group_end + block_groups
        test_group_end = group_count if fold_index == n_splits - 1 else valid_group_end + block_groups
        train_row_end = row_boundary(train_group_end)
        calibration_row_end = row_boundary(calibration_group_end)
        valid_row_end = row_boundary(valid_group_end)
        test_row_end = row_boundary(test_group_end)
        train = ordered.iloc[:train_row_end]
        calibration = ordered.iloc[train_row_end:calibration_row_end]
        valid = ordered.iloc[calibration_row_end:valid_row_end]
        test = ordered.iloc[valid_row_end:test_row_end]
        strategy = (
            f"walk_forward:{time_column}:fold={fold_index + 1}/{n_splits}:"
            "expanding_train:timestamp_groups_kept_together"
        )
        folds.append(
            _make_split(
                train, calibration, valid, test, feature_columns, target_column, strategy, time_column
            )
        )
    return folds
