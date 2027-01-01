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
    X_valid: pd.DataFrame
    X_test: pd.DataFrame
    y_train: pd.Series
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


def _make_split(
    train,
    valid,
    test,
    feature_columns,
    target_column,
    strategy,
    time_column: str | None = None,
) -> DataSplit:
    for label, part in (("train", train), ("validation", valid), ("test", test)):
        if part[target_column].nunique() != 2:
            raise ValueError(
                f"The {label} partition does not contain both classes. "
                "Use a different split design or a dataset with more fraud observations per period."
            )
    time_ranges = None
    if time_column and time_column in train.columns:
        time_ranges = {
            name: {
                "time_min": _time_value(part[time_column].min()),
                "time_max": _time_value(part[time_column].max()),
            }
            for name, part in (("train", train), ("validation", valid), ("test", test))
        }
    return DataSplit(
        X_train=train[feature_columns].copy(),
        X_valid=valid[feature_columns].copy(),
        X_test=test[feature_columns].copy(),
        y_train=train[target_column].copy(),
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
    train_fraction: float = 0.60,
    valid_fraction: float = 0.20,
    random_state: int = 42,
) -> DataSplit:
    if not (
        0.5 <= train_fraction < 0.9
        and 0.05 <= valid_fraction < 0.4
        and train_fraction + valid_fraction < 1
    ):
        raise ValueError("Invalid split fractions; test fraction must remain positive.")
    if time_column and time_column in frame.columns:
        if frame[time_column].isna().any():
            raise ValueError(f"Time column {time_column!r} contains missing values.")
        ordered = frame.sort_values(time_column, kind="mergesort").reset_index(drop=True)
        n = len(ordered)
        time_values = ordered[time_column].to_numpy()
        train_end = int(n * train_fraction)
        while 0 < train_end < n and time_values[train_end - 1] == time_values[train_end]:
            train_end += 1
        valid_end = max(int(n * (train_fraction + valid_fraction)), train_end + 1)
        while 0 < valid_end < n and time_values[valid_end - 1] == time_values[valid_end]:
            valid_end += 1
        if train_end >= valid_end or valid_end >= n:
            raise ValueError(
                "Could not form non-empty chronological partitions without splitting equal timestamps. "
                "Use a timestamp with finer granularity or revise the split fractions."
            )
        train, valid, test = (
            ordered.iloc[:train_end],
            ordered.iloc[train_end:valid_end],
            ordered.iloc[valid_end:],
        )
        strategy = f"chronological:{time_column}:timestamp_groups_kept_together"
        return _make_split(
            train,
            valid,
            test,
            feature_columns,
            target_column,
            strategy,
            time_column,
        )

    train, remainder = train_test_split(
        frame,
        test_size=1 - train_fraction,
        stratify=frame[target_column],
        random_state=random_state,
    )
    relative_valid = valid_fraction / (1 - train_fraction)
    valid, test = train_test_split(
        remainder,
        test_size=1 - relative_valid,
        stratify=remainder[target_column],
        random_state=random_state,
    )
    return _make_split(
        train,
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
    """Create expanding-window folds with separate validation and future test periods.

    Every timestamp group is assigned wholly to one partition. For each fold, the
    model is fitted on the past, its threshold is selected on the immediately
    following validation period, and metrics are measured on a later test period.
    In the next fold, previously observed periods become historical training data.
    """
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
    block_groups = (group_count - initial_train_groups) // (n_splits + 1)
    if block_groups < 1:
        raise ValueError(
            "Not enough distinct timestamps for the requested number of folds and initial training fraction."
        )

    def row_boundary(group_end: int) -> int:
        return int(np.searchsorted(group_codes, group_end, side="left"))

    folds: list[DataSplit] = []
    for fold_index in range(n_splits):
        train_group_end = initial_train_groups + fold_index * block_groups
        valid_group_end = train_group_end + block_groups
        test_group_end = (
            group_count
            if fold_index == n_splits - 1
            else valid_group_end + block_groups
        )
        train_row_end = row_boundary(train_group_end)
        valid_row_end = row_boundary(valid_group_end)
        test_row_end = row_boundary(test_group_end)

        train = ordered.iloc[:train_row_end]
        valid = ordered.iloc[train_row_end:valid_row_end]
        test = ordered.iloc[valid_row_end:test_row_end]
        strategy = (
            f"walk_forward:{time_column}:fold={fold_index + 1}/{n_splits}:"
            "expanding_train:timestamp_groups_kept_together"
        )
        folds.append(
            _make_split(
                train,
                valid,
                test,
                feature_columns,
                target_column,
                strategy,
                time_column,
            )
        )
    return folds
