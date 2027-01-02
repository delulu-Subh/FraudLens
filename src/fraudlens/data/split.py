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
    split_metadata: dict[str, object] | None = None
    time_test: pd.Series | None = None
    entity_test: pd.Series | None = None


def _time_value(value):
    if isinstance(value, np.generic):
        value = value.item()
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return value


def _make_split(
    train, calibration, valid, test, feature_columns, target_column, strategy,
    time_column=None, split_metadata=None, entity_column=None,
):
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
        split_metadata=split_metadata,
        time_test=test[time_column].copy() if time_column and time_column in test.columns else None,
        entity_test=test[entity_column].copy() if entity_column and entity_column in test.columns else None,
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
    entity_column: str | None = None,
    entity_disjoint: bool = False,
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
    if entity_disjoint:
        if not isinstance(entity_column, str) or not entity_column.strip():
            raise ValueError("Entity-disjoint splitting requires an entity_column.")
        if entity_column not in frame.columns:
            raise ValueError(f"Entity column {entity_column!r} does not exist.")
        if frame[entity_column].isna().any():
            raise ValueError(f"Entity column {entity_column!r} contains missing values.")
        if entity_column == target_column:
            raise ValueError("entity_column cannot be the target column.")
        if not time_column or time_column not in frame.columns:
            raise ValueError(
                "Entity-disjoint splitting requires a chronological column; "
                "the stratified random fallback is not used."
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
        if entity_disjoint:
            train_cutoff = times[train_end - 1]
            calibration_cutoff = times[calibration_end - 1]
            validation_cutoff = times[valid_end - 1]

            entity_bounds: dict[tuple[str, object], list[object]] = {}
            entity_row_keys: list[tuple[str, object]] = []
            for raw_entity, timestamp in zip(
                ordered[entity_column].to_numpy(), times, strict=True
            ):
                value = raw_entity.item() if isinstance(raw_entity, np.generic) else raw_entity
                if isinstance(value, bool) or not isinstance(value, (str, int, float)):
                    raise ValueError(
                        "Entity IDs must be non-empty strings or finite numeric values."
                    )
                if isinstance(value, str) and not value.strip():
                    raise ValueError(
                        "Entity IDs must be non-empty strings or finite numeric values."
                    )
                if isinstance(value, float) and not np.isfinite(value):
                    raise ValueError(
                        "Entity IDs must be non-empty strings or finite numeric values."
                    )
                key = (type(value).__name__, value)
                entity_row_keys.append(key)
                bounds = entity_bounds.get(key)
                if bounds is None:
                    entity_bounds[key] = [timestamp, timestamp, 1]
                else:
                    bounds[0] = min(bounds[0], timestamp)
                    bounds[1] = max(bounds[1], timestamp)
                    bounds[2] = int(bounds[2]) + 1

            entity_assignment: dict[tuple[str, object], str] = {}
            for key, (first_time, last_time, _row_count) in entity_bounds.items():
                if last_time <= train_cutoff:
                    partition = "train"
                elif first_time > train_cutoff and last_time <= calibration_cutoff:
                    partition = "calibration"
                elif first_time > calibration_cutoff and last_time <= validation_cutoff:
                    partition = "validation"
                elif first_time > validation_cutoff:
                    partition = "test"
                else:
                    partition = "purged"
                entity_assignment[key] = partition

            row_assignments = np.asarray(
                [entity_assignment[key] for key in entity_row_keys], dtype=object
            )
            partitions = {
                name: ordered.iloc[np.flatnonzero(row_assignments == name)]
                for name in ("train", "calibration", "validation", "test")
            }
            purged_entity_count = sum(
                partition == "purged" for partition in entity_assignment.values()
            )
            purged_rows = sum(
                int(bounds[2])
                for key, bounds in entity_bounds.items()
                if entity_assignment[key] == "purged"
            )
            split_metadata = {
                "mode": "purged_chronological_entity_disjoint",
                "entity_column": entity_column,
                "source_rows": int(len(ordered)),
                "source_entities": int(len(entity_bounds)),
                "retained_rows": int(len(ordered) - purged_rows),
                "retained_entities": int(len(entity_bounds) - purged_entity_count),
                "purged_rows": int(purged_rows),
                "purged_entities": int(purged_entity_count),
                "cutoffs": {
                    "train_end": _time_value(train_cutoff),
                    "calibration_end": _time_value(calibration_cutoff),
                    "validation_end": _time_value(validation_cutoff),
                },
                "partition_rows": {
                    name: int(len(part)) for name, part in partitions.items()
                },
                "partition_entities": {
                    name: int(
                        sum(value == name for value in entity_assignment.values())
                    )
                    for name in partitions
                },
            }
            strategy = (
                f"chronological:{time_column}:purged_entity_disjoint:"
                "timestamp_groups_kept_together"
            )
            try:
                return _make_split(
                    partitions["train"],
                    partitions["calibration"],
                    partitions["validation"],
                    partitions["test"],
                    feature_columns,
                    target_column,
                    strategy,
                    time_column,
                    split_metadata,
                )
            except ValueError as exc:
                raise ValueError(
                    f"{exc} Entity-disjoint purging removed {purged_entity_count} "
                    f"entities and {purged_rows} rows; adjust the time windows or "
                    "entity definition and retry."
                ) from exc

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
    entity_column: str | None = None,
    entity_disjoint: bool = False,
) -> list[DataSplit]:
    """Create expanding-window folds with optional purged entity-disjoint partitions."""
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
    if not isinstance(entity_disjoint, bool):
        raise ValueError("entity_disjoint must be a boolean.")
    if entity_disjoint and entity_column is None:
        raise ValueError("Entity-disjoint walk-forward splitting requires entity_column.")
    if entity_column is not None:
        if not isinstance(entity_column, str) or not entity_column.strip():
            raise ValueError("entity_column must be a non-empty column name.")
        if entity_column not in frame.columns:
            raise ValueError(f"Entity column {entity_column!r} does not exist.")
        if entity_column == target_column:
            raise ValueError("entity_column cannot be the target column.")
        if frame[entity_column].isna().any():
            raise ValueError(f"Entity column {entity_column!r} contains missing values.")
        if entity_disjoint:
            for raw_value in frame[entity_column].to_numpy():
                value = raw_value.item() if isinstance(raw_value, np.generic) else raw_value
                if isinstance(value, bool) or not (
                    isinstance(value, (str, int, float))
                    and (not isinstance(value, str) or bool(value.strip()))
                    and (not isinstance(value, float) or np.isfinite(value))
                ):
                    raise ValueError("Entity IDs must be non-empty strings or finite numeric values.")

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
        if entity_disjoint:
            in_fold_window = group_codes < test_group_end
            entity_row_keys: list[tuple[str, object] | None] = [None] * len(ordered)
            entity_bounds: dict[tuple[str, object], list[int]] = {}
            for row_index in np.flatnonzero(in_fold_window):
                raw_value = ordered.iloc[row_index][entity_column]
                value = raw_value.item() if isinstance(raw_value, np.generic) else raw_value
                key = (type(value).__name__, value)
                entity_row_keys[row_index] = key
                bounds = entity_bounds.get(key)
                group_index = int(group_codes[row_index])
                if bounds is None:
                    entity_bounds[key] = [group_index, group_index, 1]
                else:
                    bounds[0] = min(bounds[0], group_index)
                    bounds[1] = max(bounds[1], group_index)
                    bounds[2] += 1

            entity_assignment: dict[tuple[str, object], str] = {}
            for key, (first_group, last_group, _row_count) in entity_bounds.items():
                if first_group >= test_group_end:
                    partition = "outside"
                elif first_group < train_group_end:
                    partition = "train" if last_group < train_group_end else "purged"
                elif first_group < calibration_group_end:
                    partition = (
                        "calibration" if last_group < calibration_group_end else "purged"
                    )
                elif first_group < valid_group_end:
                    partition = "validation" if last_group < valid_group_end else "purged"
                else:
                    # Later source rows are outside this fold and are not used for training.
                    partition = "test"
                entity_assignment[key] = partition

            row_assignments = np.full(len(ordered), "outside", dtype=object)
            for row_index in np.flatnonzero(in_fold_window):
                entity_key = entity_row_keys[row_index]
                row_assignments[row_index] = entity_assignment[entity_key]
            partitions = {
                name: ordered.iloc[
                    np.flatnonzero((row_assignments == name) & in_fold_window)
                ]
                for name in ("train", "calibration", "validation", "test")
            }
            partition_entity_sets = {
                name: {
                    key for key, assigned in entity_assignment.items() if assigned == name
                }
                for name in ("train", "calibration", "validation", "test")
            }
            partition_names = list(partition_entity_sets)
            overlap_counts = {
                f"{left}_{right}": int(
                    len(partition_entity_sets[left] & partition_entity_sets[right])
                )
                for index, left in enumerate(partition_names)
                for right in partition_names[index + 1 :]
            }
            purged_keys = {
                key for key, assigned in entity_assignment.items() if assigned == "purged"
            }
            source_entity_keys = set(entity_bounds)
            purged_rows = int(
                sum(
                    row_assignments[row_index] == "purged" and in_fold_window[row_index]
                    for row_index in range(len(ordered))
                )
            )
            split_metadata = {
                "mode": "purged_walk_forward_entity_disjoint",
                "entity_disjoint": True,
                "entity_column": entity_column,
                "fold": fold_index + 1,
                "source_rows": int(np.sum(in_fold_window)),
                "source_entities": int(len(source_entity_keys)),
                "retained_rows": int(sum(len(part) for part in partitions.values())),
                "retained_entities": int(sum(len(items) for items in partition_entity_sets.values())),
                "purged_rows": purged_rows,
                "purged_entities": int(len(purged_keys)),
                "cutoffs": {
                    "train_end": _time_value(unique_times[train_group_end - 1]),
                    "calibration_end": _time_value(unique_times[calibration_group_end - 1]),
                    "validation_end": _time_value(unique_times[valid_group_end - 1]),
                    "test_end": _time_value(unique_times[test_group_end - 1]),
                },
                "partition_rows": {
                    name: int(len(part)) for name, part in partitions.items()
                },
                "partition_entities": {
                    name: int(len(items)) for name, items in partition_entity_sets.items()
                },
                "partition_entity_overlaps": overlap_counts,
            }
            strategy = (
                f"walk_forward:{time_column}:fold={fold_index + 1}/{n_splits}:"
                "expanding_train:purged_entity_disjoint:timestamp_groups_kept_together"
            )
            try:
                folds.append(
                    _make_split(
                        partitions["train"],
                        partitions["calibration"],
                        partitions["validation"],
                        partitions["test"],
                        feature_columns,
                        target_column,
                        strategy,
                        time_column,
                        split_metadata,
                        entity_column,
                    )
                )
            except ValueError as exc:
                raise ValueError(
                    f"{exc} Entity-disjoint purging removed {len(purged_keys)} entities "
                    f"and {purged_rows} rows in fold {fold_index + 1}; revise the time "
                    "windows or entity definition."
                ) from exc
        else:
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
                    train, calibration, valid, test, feature_columns, target_column, strategy, time_column,
                    entity_column=entity_column,
                )
            )
    return folds
