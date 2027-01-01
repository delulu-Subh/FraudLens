"""CSV loading helpers."""

from pathlib import Path

import pandas as pd


def read_transactions(path: str | Path) -> pd.DataFrame:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Dataset not found: {file_path}")
    if file_path.suffix.lower() not in {".csv", ".txt"}:
        raise ValueError("This initial release accepts CSV files only.")
    frame = pd.read_csv(file_path, low_memory=False)
    if frame.empty:
        raise ValueError(f"No rows found in {file_path}")
    return frame
