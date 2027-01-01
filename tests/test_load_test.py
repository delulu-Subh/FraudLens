from __future__ import annotations

from fraudlens.load_test import build_event_payload, percentile, run_load_test


def test_load_payload_never_includes_development_features_by_default():
    template = {
        "schema_version": "issuer-v1",
        "features": {"amount": 42.5},
        "scenario": "synthetic",
    }
    event = build_event_payload(template)
    assert "features" not in event
    assert "facts" not in event
    assert event["schema_version"] == "issuer-v1"
    assert event["transaction_id"].startswith("loadtest-")
    assert event["event_time"].endswith("+00:00")


def test_load_payload_includes_features_only_when_explicitly_enabled():
    template = {"schema_version": "legacy-pca-v1", "features": {"V1": 0.1}}
    event = build_event_payload(template, include_development_features=True)
    assert event["features"] == {"V1": 0.1}


def test_load_payload_requires_features_for_development_mode():
    try:
        build_event_payload({"schema_version": "legacy-pca-v1"}, include_development_features=True)
    except ValueError as exc:
        assert "features object is required" in str(exc)
    else:
        raise AssertionError("Expected development feature validation to fail.")


def test_nearest_rank_percentiles():
    values = [10.0, 20.0, 30.0, 40.0, 50.0]
    assert percentile(values, 50) == 30.0
    assert percentile(values, 95) == 50.0
    assert percentile([], 50) is None



def test_load_runner_aggregates_http_successes_without_retry(monkeypatch):
    received = []

    class FakeResponse:
        status = 202

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        def read(self):
            return b"{}"

    def fake_urlopen(request, timeout):
        import json

        received.append(json.loads(request.data))
        assert request.get_header("Authorization") == "Bearer test-token"
        assert timeout == 2.0
        return FakeResponse()

    monkeypatch.setattr("scripts.load_test.urlopen", fake_urlopen)
    report = run_load_test(
        base_url="http://127.0.0.1:5000/",
        token="test-token",
        template={"schema_version": "issuer-v1", "features": {"amount": 1.0}},
        requests=25,
        concurrency=5,
        timeout_seconds=2.0,
    )

    assert report["requests"] == 25
    assert report["successful_requests"] == 25
    assert report["failed_requests"] == 0
    assert report["status_counts"] == {"202": 25}
    assert report["latency_ms"]["p50"] is not None
    assert report["latency_ms"]["p95"] is not None
    assert len({event["transaction_id"] for event in received}) == 25
    assert all("features" not in event and "facts" not in event for event in received)
