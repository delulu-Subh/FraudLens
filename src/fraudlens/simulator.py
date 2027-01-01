"""Authenticated synthetic transaction producer for local demonstrations."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import numpy as np
import pandas as pd


def build_simulated_transaction(bundle: dict, *, anomaly: bool, rng: np.random.Generator, sequence: int) -> dict[str, Any]:
    features = list(bundle["feature_columns"])
    background = bundle.get("background_features")
    if not isinstance(background, pd.DataFrame) or background.empty:
        raise ValueError("Model bundle has no background_features; retrain the model before simulating.")
    row = background.iloc[int(rng.integers(0, len(background)))][features].astype(float).to_dict()
    for name in features:
        series = pd.to_numeric(background[name], errors="coerce").dropna()
        spread = float(series.std()) if len(series) > 1 else 0.0
        if spread > 0 and name.lower() != "time":
            row[name] += float(rng.normal(0.0, spread * 0.015))
    if "Time" in row:
        row["Time"] = float(max(row["Time"], 0.0) + sequence)
    if anomaly:
        amount_column = next((name for name in features if name.lower() == "amount"), None)
        if amount_column:
            row[amount_column] = max(0.01, row[amount_column] * float(rng.uniform(4.0, 9.0)))
        candidates = [name for name in features if name.lower() not in {"time", "amount"}]
        if candidates:
            selected = rng.choice(candidates, size=min(3, len(candidates)), replace=False)
            for name in selected:
                series = pd.to_numeric(background[name], errors="coerce").dropna()
                spread = float(series.std()) if len(series) > 1 else 1.0
                row[name] += float(rng.choice([-1.0, 1.0]) * max(spread, 1e-6) * rng.uniform(3.0, 5.0))
    return {
        "transaction_id": f"SIM-{sequence:06d}-{uuid.uuid4().hex[:8]}",
        "event_time": datetime.now(UTC).isoformat(),
        "schema_version": str(bundle.get("feature_schema_version", "legacy-pca-v1")),
        "features": row,
        "scenario": "synthetic_anomaly_injected" if anomaly else "baseline_simulation",
    }


def iter_simulated_transactions(bundle: dict, *, count: int, anomaly_rate: float, seed: int = 42) -> Iterator[dict[str, Any]]:
    rng = np.random.default_rng(seed)
    for sequence in range(1, count + 1):
        yield build_simulated_transaction(bundle, anomaly=bool(rng.random() < anomaly_rate), rng=rng, sequence=sequence)


def post_transaction(api_url: str, transaction: dict, *, producer_token: str, timeout: float = 10.0) -> dict:
    if not producer_token:
        raise ValueError("Set FRAUDLENS_PRODUCER_TOKEN before using the authenticated simulator.")
    parsed = urlsplit(api_url)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Simulator API URL must be an HTTP(S) origin without embedded credentials or query.")
    url = api_url.rstrip("/") + "/api/transactions"
    request = urllib.request.Request(
        url,
        data=json.dumps(transaction).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {producer_token}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310 - target is restricted to HTTP(S).
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Scoring API returned HTTP {exc.code}. Check credentials and request contract.") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Could not reach FraudLens API at {url}: {exc.reason}") from exc


def run_simulator(
    bundle: dict, *, api_url: str, producer_token: str, count: int = 100,
    interval: float = 1.0, anomaly_rate: float = 0.05, seed: int = 42,
) -> None:
    if count < 0:
        raise ValueError("count must be zero (continuous) or a positive integer.")
    if interval < 0:
        raise ValueError("interval cannot be negative.")
    if not 0 <= anomaly_rate <= 1:
        raise ValueError("anomaly_rate must be between 0 and 1.")
    if not producer_token:
        raise ValueError("Set FRAUDLENS_PRODUCER_TOKEN before using fraudlens simulate.")
    rng = np.random.default_rng(seed)
    sequence = 0
    print(f"Sending authenticated synthetic events to {api_url.rstrip('/')}/api/transactions; press Ctrl+C to stop.")
    try:
        while count == 0 or sequence < count:
            sequence += 1
            transaction = build_simulated_transaction(
                bundle, anomaly=bool(rng.random() < anomaly_rate), rng=rng, sequence=sequence
            )
            result = post_transaction(api_url, transaction, producer_token=producer_token)
            print(f"{sequence:05d} {result['transaction_id']} | {result['risk_tier']:<6} case={'yes' if result['case_created'] else 'no'}")
            if interval:
                time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\nSimulation stopped after {sequence} transaction events.")
