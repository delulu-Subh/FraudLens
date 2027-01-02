from __future__ import annotations

import pandas as pd
import pytest

from fraudlens.intelligence import analyze_transactions, normalize_transactions
from fraudlens.intelligence.demo_data import generate_demo_transactions


def test_seeded_demo_contains_rapid_dispersal_and_circular_flow():
    frame = generate_demo_transactions(rows=160, random_state=4)
    assert len(frame) == 160
    report = analyze_transactions(frame, random_state=4)
    codes = {item["code"] for item in report["findings"]}
    assert "RAPID_FUND_DISPERSAL" in codes
    assert "SHORT_CIRCULAR_FUND_FLOW" in codes
    assert report["network"]["short_cycles_detected"] >= 1
    assert report["model_evidence"]["status"] == "exploratory"
    assert report["model_evidence"]["calibrated_probability"] is False
    model_names = {m["name"] for m in report["model_evidence"]["models"]}
    assert {"isolation_forest", "local_outlier_factor"}.issubset(model_names)
    optional_names = {"hbos", "ecod"}
    skipped_names = {
        item["name"] for item in report["model_evidence"]["unavailable_candidates"]
    }
    assert optional_names.issubset(model_names | skipped_names)
    assert report["model_evidence"]["ensemble_members"] == [
        item["name"] for item in report["model_evidence"]["models"]
    ]

def test_configured_threshold_pattern_is_disabled_by_default():
    frame = pd.DataFrame([{
        "transaction_id": f"T-{i}", "event_time": f"2026-10-01T0{i}:00:00+00:00",
        "source_account": "ACC-A", "destination_account": f"ACC-{i+1}",
        "amount": 800.0, "currency": "INR",
    } for i in range(3)])
    without = analyze_transactions(frame)
    with_value = analyze_transactions(frame, review_threshold=1000.0)
    assert "POSSIBLE_THRESHOLD_PROXIMITY_PATTERN" not in {x["code"] for x in without["findings"]}
    finding = next(x for x in with_value["findings"] if x["code"] == "POSSIBLE_THRESHOLD_PROXIMITY_PATTERN")
    assert finding["evidence"]["configured_review_amount"] == 1000.0
    assert "not proof of intent" in finding["description"]

def test_cross_border_activity_is_context_only():
    frame = pd.DataFrame([{
        "transaction_id":"X-1","event_time":"2026-10-01T00:00:00+00:00",
        "source_account":"A","destination_account":"B","amount":500.0,
        "source_country":"IN","destination_country":"AE",
    }])
    report = analyze_transactions(frame)
    finding = next(x for x in report["findings"] if x["code"] == "CROSS_BORDER_MOVEMENT_CONTEXT")
    assert finding["category"] == "CONTEXT"
    assert "not inherently suspicious" in finding["description"]
    assert report["prioritized_transactions"][0]["finding_codes"] == ["CROSS_BORDER_MOVEMENT_CONTEXT"]

def test_shared_entity_reference_links_multiple_accounts():
    frame = pd.DataFrame([
      {"transaction_id":"E-1","event_time":"2026-10-01T00:00:00+00:00","source_account":"A","destination_account":"B","amount":100.0,"source_entity_id":"COMPANY-1"},
      {"transaction_id":"E-2","event_time":"2026-10-01T01:00:00+00:00","source_account":"C","destination_account":"D","amount":100.0,"source_entity_id":"COMPANY-1"},
    ])
    report = analyze_transactions(frame)
    finding = next(x for x in report["findings"] if x["code"] == "SHARED_ENTITY_ACCOUNT_LINK")
    assert finding["evidence"]["linked_account_count"] == 2

def test_schema_rejects_sensitive_columns_and_naive_timestamps():
    frame = generate_demo_transactions(rows=100)
    frame["card_number"] = "4111111111111111"
    with pytest.raises(ValueError, match="Sensitive"):
        normalize_transactions(frame)
    frame = generate_demo_transactions(rows=100).head(1)
    frame["event_time"] = "2026-10-01 10:00:00"
    with pytest.raises(ValueError, match="timezone offset"):
        normalize_transactions(frame)

def test_priority_is_not_reported_as_probability():
    report = analyze_transactions(generate_demo_transactions(rows=100))
    assert "probability" not in report
    assert all(0 <= row["priority_score"] <= 100 for row in report["prioritized_transactions"])
    assert all(row["priority_band"] in {"LOW","MEDIUM","HIGH"} for row in report["prioritized_transactions"])
