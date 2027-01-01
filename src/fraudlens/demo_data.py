"""Generate a clearly labelled synthetic dataset for smoke tests and UI demos."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd


def generate_demo_transactions(rows: int = 12_000, fraud_rate: float = 0.015, random_state: int = 42) -> pd.DataFrame:
    if rows < 500:
        raise ValueError("Generate at least 500 rows so all three partitions contain positives.")
    if not 0 < fraud_rate < 0.2:
        raise ValueError("fraud_rate must be between 0 and 0.2")
    rng = np.random.default_rng(random_state)
    y = rng.binomial(1, fraud_rate, size=rows)
    time = np.sort(rng.integers(0, 172_800, size=rows))
    amount = rng.lognormal(mean=3.0 + 0.35 * y, sigma=1.0, size=rows)
    frame = pd.DataFrame({"Time": time, "Amount": amount})
    for index in range(1, 9):
        noise = rng.normal(0, 1, size=rows)
        frame[f"V{index}"] = noise + y * rng.normal(0.35, 0.15, size=rows)
    frame["V9"] = rng.normal(0, 1, size=rows) + y * 1.1
    frame["V10"] = rng.normal(0, 1, size=rows) - y * 0.9
    frame["Class"] = y.astype(int)
    # This is synthetic, intentionally separable data; it is not a substitute for a benchmark.
    return frame


def write_demo_transactions(path: str | Path, rows: int = 12_000, fraud_rate: float = 0.015) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    generate_demo_transactions(rows, fraud_rate).to_csv(output, index=False)
    return output
