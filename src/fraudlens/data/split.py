"""Leakage-aware train/validation/test splits."""

from __future__ import annotations

from dataclasses import dataclass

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


def split_dataset(
    frame: pd.DataFrame,
    feature_columns: list[str],
    target_column: str,
    time_column: str | None = "Time",
    train_fraction: float = 0.60,
    valid_fraction: float = 0.20,
    random_state: int = 42,
) -> DataSplit:
    if not (0.5 <= train_fraction < 0.9 and 0.05 <= valid_fraction < 0.4 and train_fraction + valid_fraction < 1):
        raise ValueError("Invalid split fractions; test fraction must remain positive.")
    if time_column and time_column in frame.columns:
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
        train, valid, test = ordered.iloc[:train_end], ordered.iloc[train_end:valid_end], ordered.iloc[valid_end:]
        strategy = f"chronological:{time_column}:timestamp_groups_kept_together"
    else:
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
        strategy = "stratified_random_fallback_no_time_column"
    for label, part in (("train", train), ("validation", valid), ("test", test)):
        if part[target_column].nunique() != 2:
            raise ValueError(
                f"The {label} partition does not contain both classes. "
                "Use a different split design or a dataset with more fraud observations per period."
            )
    return DataSplit(
        X_train=train[feature_columns].copy(),
        X_valid=valid[feature_columns].copy(),
        X_test=test[feature_columns].copy(),
        y_train=train[target_column].copy(),
        y_valid=valid[target_column].copy(),
        y_test=test[target_column].copy(),
        strategy=strategy,
    )
