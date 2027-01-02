"""Generate synthetic transaction networks for the FraudLens intelligence demo."""
from __future__ import annotations

import numpy as np
import pandas as pd


def generate_demo_transactions(*, rows: int = 1_200, random_state: int = 42) -> pd.DataFrame:
    """Return synthetic routine traffic plus seeded network patterns."""
    if rows < 100 or rows > 100_000:
        raise ValueError("rows must be between 100 and 100,000.")
    rng = np.random.default_rng(random_state)
    base = pd.Timestamp("2026-10-01T00:00:00Z")
    accounts = [f"ACC-{i:04d}" for i in range(80)]
    countries = ["IN", "IN", "IN", "AE", "SG", "GB"]
    home = {account: str(rng.choice(countries)) for account in accounts}
    records = []
    for index in range(rows - 7):
        source = str(rng.choice(accounts))
        destination = str(rng.choice(accounts))
        while destination == source:
            destination = str(rng.choice(accounts))
        event = base + pd.Timedelta(seconds=int(rng.integers(0, 30 * 86400)))
        records.append({
            "transaction_id": f"DEMO-{index:06d}", "event_time": event.isoformat(),
            "source_account": source, "destination_account": destination,
            "amount": float(np.round(rng.lognormal(7.6, 0.8), 2)), "currency": "INR",
            "source_country": home[source], "destination_country": home[destination],
        })
    start = base + pd.Timedelta(days=20)
    mule = "ACC-DEMO-PASS-THROUGH"
    records.extend([
        {"transaction_id":"DEMO-PASS-IN","event_time":start.isoformat(),"source_account":"ACC-0001","destination_account":mule,"amount":50000.0,"currency":"INR","source_country":"IN","destination_country":"IN"},
        {"transaction_id":"DEMO-PASS-OUT-1","event_time":(start+pd.Timedelta(minutes=5)).isoformat(),"source_account":mule,"destination_account":"ACC-0002","amount":20000.0,"currency":"INR","source_country":"IN","destination_country":"IN"},
        {"transaction_id":"DEMO-PASS-OUT-2","event_time":(start+pd.Timedelta(minutes=12)).isoformat(),"source_account":mule,"destination_account":"ACC-0003","amount":18000.0,"currency":"INR","source_country":"IN","destination_country":"AE"},
        {"transaction_id":"DEMO-PASS-OUT-3","event_time":(start+pd.Timedelta(minutes=19)).isoformat(),"source_account":mule,"destination_account":"ACC-0004","amount":4500.0,"currency":"INR","source_country":"IN","destination_country":"SG"},
    ])
    cycle_time = start + pd.Timedelta(hours=2)
    for i, (source, destination) in enumerate([
        ("ACC-DEMO-CYCLE-A","ACC-DEMO-CYCLE-B"),
        ("ACC-DEMO-CYCLE-B","ACC-DEMO-CYCLE-C"),
        ("ACC-DEMO-CYCLE-C","ACC-DEMO-CYCLE-A"),
    ]):
        records.append({
            "transaction_id":f"DEMO-CYCLE-{i+1}",
            "event_time":(cycle_time+pd.Timedelta(minutes=10*i)).isoformat(),
            "source_account":source,"destination_account":destination,
            "amount":15000.0-500.0*i,"currency":"INR",
            "source_country":"IN","destination_country":"IN",
        })
    return pd.DataFrame(records).sort_values("event_time", kind="mergesort").reset_index(drop=True)
