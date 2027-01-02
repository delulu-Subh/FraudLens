from __future__ import annotations

import hashlib
import hmac

import pytest

from fraudlens.monitoring_notifications import (
    MonitoringWebhookConfigurationError,
    _send_signed_webhook,
    validate_monitoring_webhook,
)


def test_monitoring_webhook_is_disabled_by_default_and_requires_https():
    assert validate_monitoring_webhook(None, None) is False

    with pytest.raises(MonitoringWebhookConfigurationError, match="Both"):
        validate_monitoring_webhook("https://hooks.example.com/fraudlens", None)

    with pytest.raises(MonitoringWebhookConfigurationError, match="HTTPS"):
        validate_monitoring_webhook("http://hooks.example.com/fraudlens", "s" * 32)

    with pytest.raises(MonitoringWebhookConfigurationError, match="private"):
        validate_monitoring_webhook("https://127.0.0.1/fraudlens", "s" * 32)

    assert validate_monitoring_webhook(
        "https://hooks.example.com/fraudlens",
        "s" * 32,
    ) is True


def test_monitoring_webhook_uses_timestamped_hmac_and_stable_idempotency(monkeypatch):
    import fraudlens.monitoring_notifications as notifications

    captured = {}

    class Response:
        status_code = 202

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return Response()

    monkeypatch.setattr(notifications.requests, "post", fake_post)
    payload = {
        "schema": "fraudlens.monitoring.alert.v1",
        "tenant_id": 42,
        "alert": {"code": "BRIER_SCORE_DEGRADATION"},
    }
    secret = "test-signing-secret-that-is-at-least-32-characters"
    _send_signed_webhook(
        url="https://hooks.example.com/fraudlens",
        secret=secret,
        notification_id=73,
        payload=payload,
        timeout_seconds=4.0,
    )

    timestamp = captured["headers"]["X-FraudLens-Timestamp"]
    signature = captured["headers"]["X-FraudLens-Signature"]
    expected = hmac.new(
        secret.encode("utf-8"),
        timestamp.encode("ascii") + b"." + captured["data"],
        hashlib.sha256,
    ).hexdigest()
    assert signature == f"v1={expected}"
    assert captured["headers"]["Idempotency-Key"] == "fraudlens-monitoring-notification-73"
    assert captured["allow_redirects"] is False
    assert captured["verify"] is True
    assert captured["timeout"] == (3.0, 4.0)
