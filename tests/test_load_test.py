from __future__ import annotations

import base64
import json
from urllib.parse import parse_qs

from fraudlens.load_test import (
    ClientCredentialsTokenProvider,
    build_event_payload,
    percentile,
    run_load_test,
)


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

        def read(self):
            return b"{}"

    class FakeConnection:
        def __init__(self, host, port, timeout):
            assert host == "127.0.0.1"
            assert port == 5000
            assert timeout == 2.0
            self.headers = {}

        def request(self, method, path, body, headers):
            assert method == "POST"
            assert path == "/api/transactions"
            self.headers = headers
            received.append(json.loads(body))

        def getresponse(self):
            assert self.headers["Authorization"] == "Bearer test-token"
            return FakeResponse()

        def close(self):
            pass

    monkeypatch.setattr("fraudlens.load_test.HTTPConnection", FakeConnection)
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



def test_client_credentials_provider_caches_and_refreshes_oauth_tokens(monkeypatch):
    requests = []

    class FakeResponse:
        status = 200

        def read(self, limit=-1):
            return (
                b'{"access_token":"opaque-access-token","token_type":"Bearer",'
                b'"expires_in":900,"scope":"transactions:write"}'
            )

    class FakeConnection:
        def __init__(self, host, port, timeout):
            assert host == "issuer.example"
            assert port is None
            assert timeout == 3.0

        def request(self, method, path, body, headers):
            assert method == "POST"
            assert path == "/oauth/token"
            assert parse_qs(body.decode("ascii")) == {
                "grant_type": ["client_credentials"],
                "scope": ["transactions:write"],
            }
            expected = base64.b64encode(b"load-test-client:secret-not-logged").decode()
            assert headers["Authorization"] == f"Basic {expected}"
            assert headers["Content-Type"] == "application/x-www-form-urlencoded"
            requests.append(path)

        def getresponse(self):
            return FakeResponse()

        def close(self):
            pass

    monkeypatch.setattr("fraudlens.load_test.HTTPSConnection", FakeConnection)
    provider = ClientCredentialsTokenProvider(
        token_url="https://issuer.example/oauth/token",
        client_id="load-test-client",
        client_secret="secret-not-logged",
        timeout_seconds=3.0,
    )

    assert provider() == "opaque-access-token"
    assert provider() == "opaque-access-token"
    assert len(requests) == 1

    # Simulate expiry without waiting for the 15-minute token lifetime.
    provider._expires_at = 0
    assert provider() == "opaque-access-token"
    assert len(requests) == 2


def test_client_credentials_provider_rejects_http_for_non_loopback_hosts():
    try:
        ClientCredentialsTokenProvider(
            token_url="http://issuer.example/oauth/token",
            client_id="client",
            client_secret="secret",
            timeout_seconds=3.0,
        )
    except ValueError as exc:
        assert "HTTPS" in str(exc)
    else:
        raise AssertionError("Expected cleartext credential exchange to be rejected.")


def test_run_load_test_uses_token_provider(monkeypatch):
    received = []

    class FakeResponse:
        status = 202

        def read(self):
            return b"{}"

    class FakeConnection:
        def __init__(self, host, port, timeout):
            pass

        def request(self, method, path, body, headers):
            received.append(headers["Authorization"])

        def getresponse(self):
            return FakeResponse()

        def close(self):
            pass

    monkeypatch.setattr("fraudlens.load_test.HTTPConnection", FakeConnection)
    report = run_load_test(
        base_url="http://127.0.0.1:5000",
        token=None,
        token_provider=lambda: "refreshed-oauth-token",
        template={"schema_version": "issuer-v1"},
        requests=3,
        concurrency=2,
        timeout_seconds=2.0,
    )

    assert report["successful_requests"] == 3
    assert received == ["Bearer refreshed-oauth-token"] * 3



def test_load_runner_rejects_cleartext_http_to_non_loopback_hosts():
    try:
        run_load_test(
            base_url="http://loadtest.example",
            token="do-not-send",
            template={"schema_version": "issuer-v1"},
            requests=1,
            concurrency=1,
            timeout_seconds=2.0,
        )
    except ValueError as exc:
        assert "loopback" in str(exc)
    else:
        raise AssertionError("Expected non-loopback HTTP target to be rejected.")


def test_load_runner_allows_loopback_http():
    report = run_load_test(
        base_url="http://localhost:5000",
        token="dev-token",
        template={"schema_version": "issuer-v1"},
        requests=1,
        concurrency=1,
        timeout_seconds=2.0,
    )
    assert report["requests"] == 1
