from __future__ import annotations

import hashlib
import hmac
import importlib
import json

import pytest

_webhook = importlib.import_module("fraudlens.webhook_handler")


EVENT_ID = "11111111-1111-4111-8111-111111111111"
SECRET = "test-webhook-secret-that-is-at-least-32-bytes"


def _event():
    return {
        "event_id": EVENT_ID,
        "tenant_id": 7,
        "event_type": "transaction.scored",
        "created_at": "2027-01-02T10:15:00+00:00",
        "payload": {
            "transaction_ref": "tenant-7:producer-123:txn-001",
            "risk_tier": "HIGH",
            "case_id": 42,
        },
    }


class FakeResponse:
    def __init__(self, status_code=202):
        self.status_code = status_code
        self.closed = False

    def close(self):
        self.closed = True


def test_signed_webhook_uses_stable_idempotency_key_and_hmac():
    response = FakeResponse()
    captured = {}

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return response

    handler = _webhook.SignedWebhookEventHandler(
        url="https://risk-ops.example/events",
        secret=SECRET,
        timeout_seconds=4,
        request_post=fake_post,
    )
    handler.handle_event(None, _event())

    body = captured["data"]
    signature = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    envelope = json.loads(body)
    assert captured["url"] == "https://risk-ops.example/events"
    assert envelope["event_id"] == EVENT_ID
    assert envelope["tenant_id"] == 7
    assert captured["headers"]["Idempotency-Key"] == EVENT_ID
    assert captured["headers"]["X-FraudLens-Event-ID"] == EVENT_ID
    assert captured["headers"]["X-FraudLens-Signature"] == f"sha256={signature}"
    assert captured["headers"]["Content-Type"] == "application/json"
    assert captured["timeout"] == (3.0, 4.0)
    assert captured["verify"] is True
    assert captured["allow_redirects"] is False
    assert captured["stream"] is True
    assert response.closed is True
    assert SECRET not in captured["headers"].values()


def test_signed_webhook_accepts_all_2xx_statuses():
    response = FakeResponse(status_code=204)
    handler = _webhook.SignedWebhookEventHandler(
        url="https://risk-ops.example/events",
        secret=SECRET,
        request_post=lambda *_args, **_kwargs: response,
    )
    handler.handle_event(None, _event())
    assert response.closed is True


@pytest.mark.parametrize("status_code", [301, 302, 307, 400, 429, 500, 503])
def test_signed_webhook_rejects_redirects_and_non_success_statuses(status_code):
    response = FakeResponse(status_code=status_code)
    handler = _webhook.SignedWebhookEventHandler(
        url="https://risk-ops.example/events",
        secret=SECRET,
        request_post=lambda *_args, **_kwargs: response,
    )
    with pytest.raises(_webhook.WebhookDeliveryError, match=f"HTTP {status_code}"):
        handler.handle_event(None, _event())
    assert response.closed is True


def test_signed_webhook_sanitizes_transport_errors():
    def fail_post(*_args, **_kwargs):
        raise OSError("credential leaked in fake exception")

    handler = _webhook.SignedWebhookEventHandler(
        url="https://risk-ops.example/events",
        secret=SECRET,
        request_post=fail_post,
    )
    with pytest.raises(_webhook.WebhookDeliveryError, match="delivery failed") as error:
        handler.handle_event(None, _event())
    assert "credential leaked" not in str(error.value)


@pytest.mark.parametrize(
    "url",
    [
        "http://risk-ops.example/events",
        "https://user:pass@risk-ops.example/events",
        "https://risk-ops.example/events?token=secret",
        "https://risk-ops.example/events#fragment",
        "//risk-ops.example/events",
    ],
)
def test_signed_webhook_rejects_unsafe_endpoint_urls(url):
    with pytest.raises(RuntimeError, match="HTTPS"):
        _webhook.SignedWebhookEventHandler(url=url, secret=SECRET)


@pytest.mark.parametrize("secret", ["", "short"])
def test_signed_webhook_requires_high_entropy_shared_secret(secret):
    with pytest.raises(RuntimeError, match="32 characters"):
        _webhook.SignedWebhookEventHandler(
            url="https://risk-ops.example/events",
            secret=secret,
        )


@pytest.mark.parametrize(
    "event",
    [
        {},
        {**_event(), "event_id": "not-a-uuid"},
        {**_event(), "tenant_id": 0},
        {**_event(), "tenant_id": True},
        {**_event(), "event_type": ""},
        {**_event(), "payload": []},
    ],
)
def test_signed_webhook_rejects_invalid_event_envelopes(event):
    handler = _webhook.SignedWebhookEventHandler(url="https://risk-ops.example/events", secret=SECRET)
    with pytest.raises(_webhook.WebhookDeliveryError):
        handler.handle_event(None, event)


def test_signed_webhook_rejects_oversized_or_non_json_payloads():
    handler = _webhook.SignedWebhookEventHandler(url="https://risk-ops.example/events", secret=SECRET)
    with pytest.raises(_webhook.WebhookDeliveryError, match="256 KiB"):
        handler.handle_event(None, {**_event(), "payload": {"blob": "x" * (256 * 1024)}})
    with pytest.raises(_webhook.WebhookDeliveryError, match="serialized safely"):
        handler.handle_event(None, {**_event(), "payload": {"score": float("nan")}})


def test_webhook_factory_reads_environment(monkeypatch):
    monkeypatch.setenv("FRAUDLENS_EVENT_WEBHOOK_URL", "https://risk-ops.example/events")
    monkeypatch.setenv("FRAUDLENS_EVENT_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("FRAUDLENS_EVENT_WEBHOOK_TIMEOUT_SECONDS", "3.5")

    handler = _webhook.create_webhook_event_handler()

    assert handler.url == "https://risk-ops.example/events"
    assert handler.timeout_seconds == 3.5


def test_webhook_factory_rejects_invalid_timeout(monkeypatch):
    monkeypatch.setenv("FRAUDLENS_EVENT_WEBHOOK_URL", "https://risk-ops.example/events")
    monkeypatch.setenv("FRAUDLENS_EVENT_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("FRAUDLENS_EVENT_WEBHOOK_TIMEOUT_SECONDS", "invalid")

    with pytest.raises(RuntimeError, match="must be numeric"):
        _webhook.create_webhook_event_handler()


def test_signed_webhook_response_cleanup_failure_is_sanitized_and_retried():
    class BrokenCloseResponse(FakeResponse):
        def close(self):
            raise OSError("credential leaked from response stream")

    handler = _webhook.SignedWebhookEventHandler(
        url="https://risk-ops.example/events",
        secret=SECRET,
        request_post=lambda *_args, **_kwargs: BrokenCloseResponse(),
    )
    with pytest.raises(_webhook.WebhookDeliveryError, match="response cleanup failed") as error:
        handler.handle_event(None, _event())
    assert "credential leaked" not in str(error.value)
