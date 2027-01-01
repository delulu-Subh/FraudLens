import numpy as np
import pandas as pd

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
