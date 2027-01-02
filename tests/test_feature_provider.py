from __future__ import annotations

import base64
import json
import math
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from fraudlens.feature_provider import (
    FeatureProviderError,
    FeatureProviderResult,
    SignedIssuerRestFeatureProvider,
    _canonical_json,
    _IssuerCircuitBreaker,
    validate_provider_result,
)

_MTLS_CLIENT_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_MTLS_OTHER_CLIENT_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_MTLS_CA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _certificate_pem(private_key, *, common_name, not_before, not_after, is_ca, client_auth=False):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if client_auth:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
    return builder.sign(private_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def _valid_mtls_material(*, expired_client_certificate=False):
    now = datetime.now(UTC).replace(tzinfo=None)
    client_not_after = now - timedelta(days=1) if expired_client_certificate else now + timedelta(days=365)
    client_not_before = now - timedelta(days=10)
    ca_not_before = now - timedelta(days=365)
    ca_not_after = now + timedelta(days=3650)
    client_certificate = _certificate_pem(
        _MTLS_CLIENT_KEY,
        common_name="fraudlens-test-client",
        not_before=client_not_before,
        not_after=client_not_after,
        is_ca=False,
        client_auth=True,
    )
    ca_certificate = _certificate_pem(
        _MTLS_CA_KEY,
        common_name="fraudlens-test-issuer-ca",
        not_before=ca_not_before,
        not_after=ca_not_after,
        is_ca=True,
    )
    client_private_key = _MTLS_CLIENT_KEY.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return client_certificate, client_private_key, ca_certificate


class FakeResponse:
    def __init__(self, payload: dict):
        self.content = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    def raise_for_status(self):
        return None

    @property
    def status_code(self):
        return 200

    def iter_content(self, chunk_size):
        yield self.content

    def close(self):
        return None


def _signed_provider(
    tmp_path: Path,
    *,
    mutate=None,
    signed_at=None,
    expired_client_certificate=False,
    mismatched_client_key=False,
):
    private_key = Ed25519PrivateKey.generate()
    public_path = tmp_path / "issuer-response-public.pem"
    cert_path = tmp_path / "client.crt"
    key_path = tmp_path / "client.key"
    ca_path = tmp_path / "issuer-ca.pem"
    public_path.write_bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    client_certificate, client_private_key, ca_certificate = _valid_mtls_material(
        expired_client_certificate=expired_client_certificate,
    )
    cert_path.write_bytes(client_certificate)
    if mismatched_client_key:
        other_key = _MTLS_OTHER_CLIENT_KEY.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        key_path.write_bytes(other_key)
    else:
        key_path.write_bytes(client_private_key)
    ca_path.write_bytes(ca_certificate)

    now = datetime.now(UTC)
    envelope = {
        "key_id": "issuer-ed25519-2027",
        "source_system": "issuer-sandbox",
        "record_id": "issuer-record-10001",
        "record_version": "revision-7",
        "tenant_id": 12,
        "producer_id": "a" * 16,
        "transaction_id": "txn-10001",
        "event_time": now.isoformat(),
        "schema_version": "issuer-v1",
        "signed_at": (signed_at or now).isoformat(),
        "facts": {"amount": 125.25, "mcc": 5411},
    }
    if mutate:
        mutate(envelope)
    signature = base64.b64encode(private_key.sign(_canonical_json(envelope))).decode("ascii")
    signed_envelope = {**envelope, "signature": signature}

    calls = []

    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        response_payload = dict(signed_envelope)
        if kwargs.get("tamper_response"):
            response_payload["facts"]["amount"] = 9999
        return FakeResponse(response_payload)

    provider = SignedIssuerRestFeatureProvider(
        base_url="https://issuer.example/api",
        service_token="issuer-service-token-" + ("x" * 40),
        source_system="issuer-sandbox",
        response_public_key_file=public_path,
        response_key_id="issuer-ed25519-2027",
        feature_map={"Amount": "facts.amount", "MCC": "facts.mcc"},
        client_certificate_file=cert_path,
        client_key_file=key_path,
        ca_file=ca_path,
        timeout_seconds=4,
        request_get=fake_get,
    )
    return provider, envelope, signed_envelope, calls


def test_signed_issuer_adapter_verifies_signature_mtls_and_returns_lineage(tmp_path):
    provider, envelope, _signed, calls = _signed_provider(tmp_path)
    result = provider.build_features(
        tenant_id=12,
        producer_id="a" * 16,
        transaction_id="txn-10001",
        facts=None,
        event_time=envelope["event_time"],
        schema_version="issuer-v1",
    )

    assert isinstance(result, FeatureProviderResult)
    assert result.features == {"Amount": 125.25, "MCC": 5411.0}
    assert result.provenance["signature_verified"] is True
    assert result.provenance["source_system"] == "issuer-sandbox"
    assert result.provenance["source_record_id"] == "issuer-record-10001"
    assert result.provenance["signing_key_id"] == "issuer-ed25519-2027"
    assert calls[0][0] == (
        "https://issuer.example/api/v1/tenants/12/producers/"
        + ("a" * 16)
        + "/transactions/txn-10001"
    )
    kwargs = calls[0][1]
    assert kwargs["cert"][0].endswith("client.crt")
    assert kwargs["verify"].endswith("issuer-ca.pem")
    assert kwargs["timeout"] == (3.0, 4.0)
    assert kwargs["allow_redirects"] is False
    assert kwargs["stream"] is True


@pytest.mark.parametrize(
    "mutation, message",
    [
        (lambda payload: payload.update({"tenant_id": 99}), "identity or schema"),
        (lambda payload: payload.update({"producer_id": "b" * 16}), "identity or schema"),
        (lambda payload: payload.update({"schema_version": "issuer-v2"}), "identity or schema"),
    ],
)
def test_signed_issuer_adapter_rejects_signed_identity_mismatch(tmp_path, mutation, message):
    provider, envelope, _signed, _calls = _signed_provider(tmp_path, mutate=mutation)
    with pytest.raises(FeatureProviderError, match=message):
        provider.build_features(
            tenant_id=12,
            producer_id="a" * 16,
            transaction_id="txn-10001",
            facts=None,
            event_time=envelope["event_time"],
            schema_version="issuer-v1",
        )


def test_signed_issuer_adapter_rejects_tampered_signature(tmp_path):
    provider, envelope, _signed, calls = _signed_provider(tmp_path)
    original = provider.request_get

    def tampering_get(url, **kwargs):
        response = original(url, **kwargs)
        decoded = json.loads(response.content)
        decoded["facts"]["amount"] = 9999
        response.content = json.dumps(decoded).encode("utf-8")
        return response

    provider.request_get = tampering_get
    with pytest.raises(FeatureProviderError, match="signature verification"):
        provider.build_features(
            tenant_id=12,
            producer_id="a" * 16,
            transaction_id="txn-10001",
            facts=None,
            event_time=envelope["event_time"],
            schema_version="issuer-v1",
        )


def test_signed_issuer_adapter_rejects_stale_signed_response(tmp_path):
    provider, envelope, _signed, _calls = _signed_provider(
        tmp_path,
        signed_at=datetime.now(UTC) - timedelta(minutes=6),
    )
    with pytest.raises(FeatureProviderError, match="freshness"):
        provider.build_features(
            tenant_id=12,
            producer_id="a" * 16,
            transaction_id="txn-10001",
            facts=None,
            event_time=envelope["event_time"],
            schema_version="issuer-v1",
        )


def test_signed_issuer_adapter_refuses_producer_facts(tmp_path):
    provider, envelope, _signed, _calls = _signed_provider(tmp_path)
    with pytest.raises(FeatureProviderError, match="does not accept"):
        provider.build_features(
            tenant_id=12,
            producer_id="a" * 16,
            transaction_id="txn-10001",
            facts={"amount": 125.25},
            event_time=envelope["event_time"],
            schema_version="issuer-v1",
        )


def test_production_provider_result_requires_verified_provenance():
    with pytest.raises(FeatureProviderError, match="must return signed"):
        validate_provider_result(
            {"Amount": 1.0},
            ["Amount"],
            require_provenance=True,
        )


def test_provider_result_rejects_incomplete_or_unverified_lineage():
    result = FeatureProviderResult(
        features={"Amount": 1.0},
        provenance={"signature_verified": False},
    )
    with pytest.raises(FeatureProviderError, match="incomplete provenance"):
        validate_provider_result(result, ["Amount"], require_provenance=True)


class RawIssuerResponse:
    def __init__(self, content: bytes, *, status_code: int = 200):
        self.content = content
        self.status_code = status_code
        self.closed = False

    def raise_for_status(self):
        return None

    def iter_content(self, chunk_size):
        for offset in range(0, len(self.content), chunk_size):
            yield self.content[offset : offset + chunk_size]

    def close(self):
        self.closed = True


def _invoke_provider(provider, envelope, *, event_time=None):
    return provider.build_features(
        tenant_id=12,
        producer_id="a" * 16,
        transaction_id="txn-10001",
        facts=None,
        event_time=event_time or envelope["event_time"],
        schema_version="issuer-v1",
    )


def test_signed_issuer_adapter_rejects_untrusted_signing_key_id(tmp_path):
    provider, envelope, _signed, _calls = _signed_provider(
        tmp_path,
        mutate=lambda payload: payload.update({"key_id": "attacker-controlled-key"}),
    )
    with pytest.raises(FeatureProviderError, match="key ID is not trusted"):
        _invoke_provider(provider, envelope)


def test_signed_issuer_adapter_rejects_duplicate_json_keys_and_closes_response(tmp_path):
    provider, envelope, signed, _calls = _signed_provider(tmp_path)
    raw = json.dumps(signed, separators=(",", ":")).replace(
        '"transaction_id":',
        '"transaction_id":"ambiguous-duplicate","transaction_id":',
        1,
    ).encode("utf-8")
    response = RawIssuerResponse(raw)
    provider.request_get = lambda _url, **_kwargs: response

    with pytest.raises(FeatureProviderError, match="duplicate JSON keys"):
        _invoke_provider(provider, envelope)
    assert response.closed is True


def test_signed_issuer_adapter_rejects_oversized_response_and_closes_response(tmp_path):
    provider, envelope, _signed, _calls = _signed_provider(tmp_path)
    response = RawIssuerResponse(b"x" * (1024 * 1024 + 1))
    provider.request_get = lambda _url, **_kwargs: response

    with pytest.raises(FeatureProviderError, match="1 MiB"):
        _invoke_provider(provider, envelope)
    assert response.closed is True


def test_signed_issuer_adapter_rejects_non_200_status_without_following_redirect(tmp_path):
    provider, envelope, _signed, calls = _signed_provider(tmp_path)
    response = RawIssuerResponse(b"{}", status_code=302)
    provider.request_get = lambda _url, **kwargs: (calls.append(kwargs) or response)

    with pytest.raises(FeatureProviderError, match="unexpected HTTP status"):
        _invoke_provider(provider, envelope)
    assert calls[0]["allow_redirects"] is False
    assert response.closed is True


def test_signed_issuer_adapter_normalizes_transport_failures(tmp_path):
    provider, envelope, _signed, _calls = _signed_provider(tmp_path)

    def timeout(_url, **_kwargs):
        raise requests.Timeout("upstream timeout detail")

    provider.request_get = timeout
    with pytest.raises(FeatureProviderError, match="lookup failed"):
        _invoke_provider(provider, envelope)


def test_signed_issuer_adapter_rejects_event_timestamp_mismatch(tmp_path):
    provider, envelope, _signed, _calls = _signed_provider(tmp_path)
    wrong_event_time = (
        datetime.fromisoformat(envelope["event_time"].replace("Z", "+00:00"))
        + timedelta(seconds=1)
    ).isoformat()

    with pytest.raises(FeatureProviderError, match="event time does not match"):
        _invoke_provider(provider, envelope, event_time=wrong_event_time)


def test_signed_issuer_adapter_rejects_future_signed_response(tmp_path):
    provider, envelope, _signed, _calls = _signed_provider(
        tmp_path,
        signed_at=datetime.now(UTC) + timedelta(minutes=2),
    )
    with pytest.raises(FeatureProviderError, match="freshness"):
        _invoke_provider(provider, envelope)


def test_signed_issuer_adapter_rejects_nested_payment_credentials(tmp_path):
    provider, envelope, _signed, _calls = _signed_provider(
        tmp_path,
        mutate=lambda payload: payload["facts"].update(
            {"metadata": {"card_number": "4111111111111111"}}
        ),
    )
    with pytest.raises(
        FeatureProviderError,
        match="prohibited payment or authentication fields",
    ):
        _invoke_provider(provider, envelope)


def test_signed_issuer_adapter_rejects_non_finite_mapped_values(tmp_path):
    provider, envelope, _signed, _calls = _signed_provider(
        tmp_path,
        mutate=lambda payload: payload["facts"].update({"amount": "NaN"}),
    )
    with pytest.raises(FeatureProviderError, match="non-finite feature"):
        _invoke_provider(provider, envelope)


def test_signed_issuer_adapter_rejects_missing_mapped_feature(tmp_path):
    provider, envelope, _signed, _calls = _signed_provider(
        tmp_path,
        mutate=lambda payload: payload["facts"].pop("amount"),
    )
    with pytest.raises(FeatureProviderError, match="missing a mapped feature"):
        _invoke_provider(provider, envelope)


def test_signed_issuer_adapter_rejects_excessive_json_nesting(tmp_path):
    provider, envelope, _signed, _calls = _signed_provider(tmp_path)
    response = RawIssuerResponse(b"[" * 10000 + b"0" + b"]" * 10000)
    provider.request_get = lambda _url, **_kwargs: response

    with pytest.raises(FeatureProviderError, match="lookup failed"):
        _invoke_provider(provider, envelope)
    assert response.closed is True


def test_signed_issuer_adapter_bounds_nested_facts_depth(tmp_path):
    def add_deep_nested_value(payload):
        nested = {"leaf": 1}
        for _ in range(40):
            nested = {"node": nested}
        payload["facts"]["metadata"] = nested

    provider, envelope, _signed, _calls = _signed_provider(
        tmp_path,
        mutate=add_deep_nested_value,
    )
    with pytest.raises(FeatureProviderError, match="nesting exceeds the 32-level"):
        _invoke_provider(provider, envelope)


def test_signed_issuer_adapter_rejects_mismatched_mtls_client_key(tmp_path):
    with pytest.raises(RuntimeError, match="does not match its private key"):
        _signed_provider(tmp_path, mismatched_client_key=True)


def test_signed_issuer_adapter_rejects_expired_mtls_client_certificate(tmp_path):
    with pytest.raises(RuntimeError, match="expired or not yet valid"):
        _signed_provider(tmp_path, expired_client_certificate=True)

def test_issuer_circuit_breaker_opens_after_threshold_and_allows_one_recovery_probe():
    now = [100.0]
    breaker = _IssuerCircuitBreaker(
        failure_threshold=2,
        reset_timeout_seconds=10,
        clock=lambda: now[0],
    )

    breaker.record_failure()
    breaker.before_call()
    breaker.record_failure()
    with pytest.raises(FeatureProviderError, match="circuit is open"):
        breaker.before_call()

    now[0] += 10
    breaker.before_call()
    with pytest.raises(FeatureProviderError, match="probe is in progress"):
        breaker.before_call()

    breaker.record_success()
    breaker.before_call()


def test_issuer_circuit_breaker_reopens_after_failed_recovery_probe():
    now = [50.0]
    breaker = _IssuerCircuitBreaker(
        failure_threshold=1,
        reset_timeout_seconds=5,
        clock=lambda: now[0],
    )
    breaker.record_failure()
    now[0] += 5
    breaker.before_call()
    breaker.record_failure()
    with pytest.raises(FeatureProviderError, match="circuit is open"):
        breaker.before_call()


@pytest.mark.parametrize(
    "threshold, reset_timeout",
    [(0, 5), (21, 5), (True, 5), (2, 0), (2, 301), (2, float("nan"))],
)
def test_issuer_circuit_breaker_rejects_unsafe_configuration(threshold, reset_timeout):
    with pytest.raises(RuntimeError, match="circuit-breaker"):
        _IssuerCircuitBreaker(
            failure_threshold=threshold,
            reset_timeout_seconds=reset_timeout,
        )


def test_signed_issuer_provider_circuit_breaker_fails_fast_after_transport_failures(tmp_path):
    provider, envelope, _signed, _calls = _signed_provider(tmp_path)
    provider.circuit_breaker = _IssuerCircuitBreaker(
        failure_threshold=1,
        reset_timeout_seconds=30,
    )
    calls = []

    def timeout(_url, **_kwargs):
        calls.append(True)
        raise requests.Timeout("upstream private detail")

    provider.request_get = timeout
    with pytest.raises(FeatureProviderError, match="lookup failed"):
        _invoke_provider(provider, envelope)
    with pytest.raises(FeatureProviderError, match="circuit is open"):
        _invoke_provider(provider, envelope)
    assert len(calls) == 1


def test_signed_issuer_provider_does_not_open_circuit_for_client_http_errors(tmp_path):
    provider, envelope, _signed, calls = _signed_provider(tmp_path)
    response = RawIssuerResponse(b"{}", status_code=404)
    provider.request_get = lambda _url, **kwargs: (calls.append(kwargs) or response)

    with pytest.raises(FeatureProviderError, match="unexpected HTTP status"):
        _invoke_provider(provider, envelope)
    assert response.closed is True

    # A client-side 4xx is not an availability failure and must not trip the breaker.
    response2 = RawIssuerResponse(b"{}", status_code=404)
    provider.request_get = lambda _url, **kwargs: (calls.append(kwargs) or response2)
    with pytest.raises(FeatureProviderError, match="unexpected HTTP status"):
        _invoke_provider(provider, envelope)
    assert response2.closed is True


def test_signed_issuer_provider_handles_concurrent_verified_requests(tmp_path):
    provider, envelope, _signed, calls = _signed_provider(tmp_path)
    worker_count = 8
    barrier = threading.Barrier(worker_count)
    original_get = provider.request_get

    def concurrent_get(url, **kwargs):
        barrier.wait(timeout=10)
        return original_get(url, **kwargs)

    provider.request_get = concurrent_get

    def request_one(_index):
        return _invoke_provider(provider, envelope)

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        results = list(executor.map(request_one, range(worker_count)))

    assert len(calls) == worker_count
    assert all(result.features == {"Amount": 125.25, "MCC": 5411.0} for result in results)
    assert all(result.provenance["signature_verified"] is True for result in results)


def test_issuer_provider_uses_isolated_pooled_http_sessions_per_thread(tmp_path, monkeypatch):
    provider, _envelope, _signed, _calls = _signed_provider(tmp_path)
    worker_count = 6
    barrier = threading.Barrier(worker_count)
    created_sessions = []
    created_lock = threading.Lock()

    class FakeAdapter:
        def __init__(self, **kwargs):
            self.options = kwargs

    class FakeSession:
        def __init__(self):
            self.adapters = {}
            self.calls = 0
            self.closed = False
            with created_lock:
                created_sessions.append(self)

        def mount(self, prefix, adapter):
            self.adapters[prefix] = adapter

        def get(self, _url, **_kwargs):
            self.calls += 1
            barrier.wait(timeout=10)
            return id(self)

        def close(self):
            self.closed = True

    monkeypatch.setattr("fraudlens.feature_provider.requests.Session", FakeSession)
    monkeypatch.setattr(
        "fraudlens.feature_provider.requests.adapters.HTTPAdapter",
        FakeAdapter,
    )
    provider.request_get = provider._request_get

    def call(_index):
        return provider.request_get("https://issuer.example/health")

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        first_batch = list(executor.map(call, range(worker_count)))
        second_batch = list(executor.map(call, range(worker_count)))

    assert len(set(first_batch)) == worker_count
    assert len(set(second_batch)) == worker_count
    assert set(first_batch) == set(second_batch)
    assert len(created_sessions) == worker_count
    assert all(session.calls == 2 for session in created_sessions)
    assert all(
        session.adapters["https://"].options
        == {
            "pool_connections": 2,
            "pool_maxsize": 1,
            "max_retries": 0,
            "pool_block": True,
        }
        for session in created_sessions
    )

    provider.close()
    provider.close()
    assert all(session.closed for session in created_sessions)
    with pytest.raises(FeatureProviderError, match="HTTP client is closed"):
        provider.request_get("https://issuer.example/health")


def test_issuer_provider_instances_keep_independent_breaker_state(tmp_path):
    worker_one_dir = tmp_path / "worker-one"
    worker_two_dir = tmp_path / "worker-two"
    worker_one_dir.mkdir()
    worker_two_dir.mkdir()
    provider_one, _envelope_one, _signed_one, _calls_one = _signed_provider(
        worker_one_dir
    )
    provider_two, _envelope_two, _signed_two, _calls_two = _signed_provider(
        worker_two_dir
    )
    provider_one.circuit_breaker = _IssuerCircuitBreaker(
        failure_threshold=1,
        reset_timeout_seconds=30,
    )

    provider_one.circuit_breaker.record_failure()
    with pytest.raises(FeatureProviderError, match="circuit is open"):
        provider_one.circuit_breaker.before_call()

    # A separate provider object (as constructed in another worker) has fresh state.
    provider_two.circuit_breaker.before_call()
    assert provider_two.circuit_breaker._failure_count == 0



def test_signed_issuer_adapter_synthetic_concurrency_load(
    tmp_path,
    monkeypatch,
    record_property,
):
    """Exercise signature verification and per-thread sessions under synthetic load."""
    provider, envelope, signed, _calls = _signed_provider(tmp_path)
    worker_count = 12
    request_count = 192
    first_request_barrier = threading.Barrier(worker_count)
    sessions = []
    sessions_lock = threading.Lock()

    class SyntheticIssuerSession:
        def __init__(self):
            self.calls = 0
            self.closed = False
            self.mounts = {}
            with sessions_lock:
                sessions.append(self)

        def mount(self, prefix, adapter):
            self.mounts[prefix] = adapter

        def get(self, _url, **kwargs):
            self.calls += 1
            assert kwargs["cert"] == provider.client_certificate
            assert kwargs["verify"] == provider.ca_file
            assert kwargs["timeout"] == (3.0, provider.timeout_seconds)
            assert kwargs["allow_redirects"] is False
            assert kwargs["stream"] is True
            if self.calls == 1:
                first_request_barrier.wait(timeout=15)
            return FakeResponse(signed)

        def close(self):
            self.closed = True

    monkeypatch.setattr(
        "fraudlens.feature_provider.requests.Session",
        SyntheticIssuerSession,
    )
    provider.request_get = provider._request_get

    def measured_request(_index):
        started_at = time.perf_counter()
        result = _invoke_provider(provider, envelope)
        return result, (time.perf_counter() - started_at) * 1000

    started_at = time.perf_counter()
    try:
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            outcomes = list(executor.map(measured_request, range(request_count)))
    finally:
        provider.close()
    elapsed_seconds = time.perf_counter() - started_at

    results = [item[0] for item in outcomes]
    latencies = sorted(item[1] for item in outcomes)

    def nearest_rank(quantile):
        return latencies[max(0, math.ceil(quantile * len(latencies)) - 1)]

    assert len(results) == request_count
    assert all(
        result.features == {"Amount": 125.25, "MCC": 5411.0}
        and result.provenance["signature_verified"] is True
        for result in results
    )
    assert len(sessions) == worker_count
    assert sum(session.calls for session in sessions) == request_count
    assert all(session.calls > 0 and session.closed for session in sessions)

    report = {
        "transport": "synthetic in-process signed responses; no network traffic",
        "requests": request_count,
        "concurrency": worker_count,
        "successful": len(results),
        "failed": 0,
        "duration_seconds": round(elapsed_seconds, 4),
        "throughput_requests_per_second": round(request_count / elapsed_seconds, 2),
        "latency_ms": {
            "p50": round(nearest_rank(0.50), 3),
            "p95": round(nearest_rank(0.95), 3),
            "p99": round(nearest_rank(0.99), 3),
            "max": round(latencies[-1], 3),
        },
        "thread_local_sessions": len(sessions),
    }
    for name, value in (
        ("issuer_synthetic_requests", request_count),
        ("issuer_synthetic_concurrency", worker_count),
        ("issuer_synthetic_throughput_rps", report["throughput_requests_per_second"]),
        ("issuer_synthetic_p50_ms", report["latency_ms"]["p50"]),
        ("issuer_synthetic_p95_ms", report["latency_ms"]["p95"]),
        ("issuer_synthetic_p99_ms", report["latency_ms"]["p99"]),
    ):
        record_property(name, value)
    print("ISSUER_SYNTHETIC_LOAD " + json.dumps(report, sort_keys=True))
