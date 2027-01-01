"""Lightweight population stability index (PSI) drift monitoring."""

from __future__ import annotations

import numpy as np
import pandas as pd


def _psi(reference: np.ndarray, current: np.ndarray, bins: int = 10) -> float:
    reference = reference[np.isfinite(reference)]
    current = current[np.isfinite(current)]
    if len(reference) == 0 or len(current) == 0:
        return float("nan")
    edges = np.unique(np.quantile(reference, np.linspace(0, 1, bins + 1)))
    if len(edges) < 3:
        return 0.0 if np.allclose(reference.mean(), current.mean()) else float("inf")
    edges[0], edges[-1] = -np.inf, np.inf
    ref_counts = np.histogram(reference, bins=edges)[0].astype(float)
    cur_counts = np.histogram(current, bins=edges)[0].astype(float)
    ref_pct = np.clip(ref_counts / max(ref_counts.sum(), 1), 1e-6, None)
    cur_pct = np.clip(cur_counts / max(cur_counts.sum(), 1), 1e-6, None)
    return float(np.sum((cur_pct - ref_pct) * np.log(cur_pct / ref_pct)))


def compare_drift(reference: pd.DataFrame, current: pd.DataFrame, columns: list[str] | None = None) -> pd.DataFrame:
    selected = columns or [c for c in reference.columns if c in current.columns]
    missing = [c for c in selected if c not in current.columns]
    if missing:
        raise ValueError(f"Current dataset is missing reference columns: {missing}")
    rows = []
    for column in selected:
        ref = pd.to_numeric(reference[column], errors="coerce").to_numpy(dtype=float)
        cur = pd.to_numeric(current[column], errors="coerce").to_numpy(dtype=float)
        value = _psi(ref, cur)
        status = "not_comparable" if not np.isfinite(value) else "stable" if value < 0.10 else "watch" if value < 0.25 else "drift"
        rows.append({"feature": column, "psi": value, "status": status})
    return pd.DataFrame(rows).sort_values("psi", ascending=False, na_position="last").reset_index(drop=True)
