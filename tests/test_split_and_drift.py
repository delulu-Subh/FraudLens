import numpy as np
import pandas as pd
import pytest

from fraudlens.data.split import split_dataset
from fraudlens.drift import compare_drift


def test_time_split_is_chronological():
    frame = pd.DataFrame({"Time": np.arange(1000), "x": np.arange(1000), "Class": [0, 1] * 500})
    split = split_dataset(frame, ["Time", "x"], "Class")
    assert split.strategy.startswith("chronological:Time")
    assert split.X_train["Time"].max() < split.X_calibration["Time"].min()
    assert split.X_calibration["Time"].max() < split.X_valid["Time"].min()
    assert split.X_valid["Time"].max() < split.X_test["Time"].min()
    assert split.y_calibration.nunique() == 2


def test_psi_identifies_shifted_feature():
    rng = np.random.default_rng(12)
    reference = pd.DataFrame({"stable": rng.normal(0, 1, 4000), "shifted": rng.normal(0, 1, 4000)})
    current = pd.DataFrame({"stable": rng.normal(0, 1, 4000), "shifted": rng.normal(3, 1, 4000)})
    result = compare_drift(reference, current)
    statuses = dict(zip(result["feature"], result["status"], strict=True))
    assert statuses["shifted"] == "drift"
    assert statuses["stable"] in {"stable", "watch"}


def test_time_split_keeps_equal_timestamps_in_one_partition():
    times = np.repeat(np.arange(200), 5)
    frame = pd.DataFrame({"Time": times, "x": np.arange(len(times)), "Class": [0, 1] * (len(times) // 2)})
    split = split_dataset(frame, ["Time", "x"], "Class")
    assert split.X_train["Time"].max() < split.X_calibration["Time"].min()
    assert split.X_calibration["Time"].max() < split.X_valid["Time"].min()
    assert split.X_valid["Time"].max() < split.X_test["Time"].min()
    assert split.y_calibration.nunique() == 2



def test_entity_disjoint_chronological_split_purges_entities_crossing_boundaries():
    entity_ids = [f"entity-{index}" for index in range(100)]
    entity_ids[49] = entity_ids[50] = "cross-train-calibration"
    entity_ids[59] = entity_ids[60] = "cross-calibration-validation"
    entity_ids[79] = entity_ids[80] = "cross-validation-test"
    frame = pd.DataFrame(
        {
            "Time": np.arange(100),
            "entity_id": entity_ids,
            "signal": np.arange(100, dtype=float),
            "Class": np.tile([0, 1], 50),
        }
    )

    split = split_dataset(
        frame,
        ["Time", "signal", "entity_id"],
        "Class",
        entity_column="entity_id",
        entity_disjoint=True,
    )

    entity_sets = [
        set(split.X_train["entity_id"]),
        set(split.X_calibration["entity_id"]),
        set(split.X_valid["entity_id"]),
        set(split.X_test["entity_id"]),
    ]
    assert all(
        entity_sets[left].isdisjoint(entity_sets[right])
        for left in range(4)
        for right in range(left + 1, 4)
    )
    retained_entities = set().union(*entity_sets)
    assert "cross-train-calibration" not in retained_entities
    assert "cross-calibration-validation" not in retained_entities
    assert "cross-validation-test" not in retained_entities
    assert split.split_metadata["mode"] == "purged_chronological_entity_disjoint"
    assert split.split_metadata["purged_entities"] == 3
    assert split.split_metadata["purged_rows"] == 6
    assert split.split_metadata["retained_rows"] == 94
    assert split.y_train.nunique() == 2
    assert split.y_calibration.nunique() == 2
    assert split.y_valid.nunique() == 2
    assert split.y_test.nunique() == 2
    assert split.X_train["Time"].max() < split.X_calibration["Time"].min()
    assert split.X_calibration["Time"].max() < split.X_valid["Time"].min()
    assert split.X_valid["Time"].max() < split.X_test["Time"].min()


def test_entity_disjoint_split_requires_entity_and_chronological_columns():
    frame = pd.DataFrame(
        {
            "Time": np.arange(100),
            "entity_id": [f"entity-{index}" for index in range(100)],
            "signal": np.arange(100, dtype=float),
            "Class": np.tile([0, 1], 50),
        }
    )
    with pytest.raises(ValueError, match="requires an entity_column"):
        split_dataset(frame, ["signal"], "Class", entity_disjoint=True)
    with pytest.raises(ValueError, match="requires a chronological column"):
        split_dataset(
            frame.drop(columns=["Time"]),
            ["signal", "entity_id"],
            "Class",
            entity_column="entity_id",
            entity_disjoint=True,
        )
