import hashlib
import hmac
import json

import pytest
from sqlalchemy import func, select

from fraudlens.monitoring_receiver import (
    IDEMPOTENCY_KEY_PATTERN,
    MonitoringReceiverConfigurationError,
    create_monitoring_receiver_app,
    monitoring_webhook_receipts,
)

SECRET = "receiver-test-secret-" + ("x" * 32)
NOW = 1_800_000_000
ENDPOINT = "/webhooks/fraudlens/monitoring"


def notification_payload(*, occurrence_count: int = 1) -> dict:
    return {
        "schema": "fraudlens.monitoring.alert.v1",
        "notification_type": "opened",
        "notification_idempotency_scope": "alert:42:run:7b7e5cb7-9c16-4e92-9e87-9877f1e73b24",
        "tenant_id": 17,
        "environment": "production",
        "model_version": "fraud-model-2027-01",
        "alert": {
            "id": 42,
            "code": "AP_DEGRADATION",
            "severity": "critical",
            "status": "OPEN",
            "occurrence_count": occurrence_count,
            "first_seen_at": "2027-01-01T00:00:00+00:00",
            "last_seen_at": "2027-01-01T00:00:00+00:00",
            "details": {"baseline_ap": 0.71, "latest_ap": 0.62},
        },
        "monitoring_run": {
            "id": "7b7e5cb7-9c16-4e92-9e87-9877f1e73b24",
            "report_sha256": hashlib.sha256(b"report").hexdigest(),
            "evaluated_at": "2027-01-01T00:00:00+00:00",
            "status": "ALERTS_PRESENT",
        },
    }


def signed_headers(
    body: bytes,
    *,
    timestamp: int = NOW,
    key: str = "fraudlens-monitoring-notification-105",
    secret: str = SECRET,
) -> dict[str, str]:
    timestamp_text = str(timestamp)
    digest = hmac.new(
        secret.encode("utf-8"),
        timestamp_text.encode("ascii") + b"." + body,
        hashlib.sha256,
    ).hexdigest()
    return {
        "X-FraudLens-Timestamp": timestamp_text,
        "X-FraudLens-Signature": "v1=" + digest,
        "Idempotency-Key": key,
    }


def sign_payload(payload: dict) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def make_receiver(tmp_path):
    database_url = "sqlite:///" + str(tmp_path / "receiver.sqlite")
    app = create_monitoring_receiver_app(
        database_url=database_url,
        secret=SECRET,
        clock=lambda: NOW,
        create_schema=True,
    )
    app.config.update(TESTING=True)
    return app


def test_receiver_commits_durable_receipt_before_accepting_duplicate(tmp_path):
    app = make_receiver(tmp_path)
    client = app.test_client()
    payload = notification_payload()
    body = sign_payload(payload)
    headers = signed_headers(body)

    accepted = client.post(ENDPOINT, data=body, headers=headers, content_type="application/json")
    duplicate = client.post(ENDPOINT, data=body, headers=headers, content_type="application/json")

    assert accepted.status_code == 202
    assert accepted.json == {
        "status": "accepted",
        "idempotency_key": "fraudlens-monitoring-notification-105",
        "receipt_durable": True,
    }
    assert duplicate.status_code == 200
    assert duplicate.json["status"] == "duplicate"

    engine = app.extensions["fraudlens_monitoring_receiver_engine"]
    with engine.connect() as connection:
        count = connection.execute(
            select(func.count()).select_from(monitoring_webhook_receipts)
        ).scalar_one()
    assert count == 1
    assert client.get("/health/live").status_code == 200
    assert client.get("/health/ready").status_code == 200


def test_receiver_rejects_reused_idempotency_key_with_changed_payload(tmp_path):
    app = make_receiver(tmp_path)
    client = app.test_client()
    first_body = sign_payload(notification_payload())
    changed_body = sign_payload(notification_payload(occurrence_count=2))

    first = client.post(
        ENDPOINT,
        data=first_body,
        headers=signed_headers(first_body),
        content_type="application/json",
    )
    conflict = client.post(
        ENDPOINT,
        data=changed_body,
        headers=signed_headers(changed_body),
        content_type="application/json",
    )

    assert first.status_code == 202
    assert conflict.status_code == 409
    assert conflict.json["error"] == "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT"


def test_receiver_rejects_invalid_signature_and_stale_timestamp(tmp_path):
    app = make_receiver(tmp_path)
    client = app.test_client()
    body = sign_payload(notification_payload())
    bad_signature = signed_headers(body)
    bad_signature["X-FraudLens-Signature"] = "v1=" + ("0" * 64)

    rejected_signature = client.post(
        ENDPOINT,
        data=body,
        headers=bad_signature,
        content_type="application/json",
    )
    stale = client.post(
        ENDPOINT,
        data=body,
        headers=signed_headers(body, timestamp=NOW - 301, key="fraudlens-monitoring-notification-106"),
        content_type="application/json",
    )

    assert rejected_signature.status_code == 401
    assert rejected_signature.json["error"] == "SIGNATURE_VERIFICATION_FAILED"
    assert stale.status_code == 401
    assert stale.json["error"] == "SIGNATURE_TIMESTAMP_OUT_OF_RANGE"


def test_receiver_rejects_duplicate_json_keys_and_invalid_payload_contract(tmp_path):
    app = make_receiver(tmp_path)
    client = app.test_client()
    duplicate_keys = b'{"schema":"fraudlens.monitoring.alert.v1","schema":"fraudlens.monitoring.alert.v1"}'
    duplicate_response = client.post(
        ENDPOINT,
        data=duplicate_keys,
        headers=signed_headers(duplicate_keys),
        content_type="application/json",
    )
    malformed_payload = sign_payload({"schema": "unexpected"})
    malformed_response = client.post(
        ENDPOINT,
        data=malformed_payload,
        headers=signed_headers(malformed_payload, key="fraudlens-monitoring-notification-107"),
        content_type="application/json",
    )

    assert duplicate_response.status_code == 400
    assert duplicate_response.json["error"] == "INVALID_JSON_PAYLOAD"
    assert malformed_response.status_code == 400
    assert malformed_response.json["error"] == "INVALID_MONITORING_NOTIFICATION"


def test_receiver_rejects_bad_headers_encoding_and_media_type(tmp_path):
    app = make_receiver(tmp_path)
    client = app.test_client()
    body = sign_payload(notification_payload())

    missing_headers = client.post(ENDPOINT, data=body, content_type="application/json")
    wrong_media_type = client.post(
        ENDPOINT,
        data=body,
        headers=signed_headers(body),
        content_type="text/plain",
    )
    compressed = client.post(
        ENDPOINT,
        data=body,
        headers={**signed_headers(body), "Content-Encoding": "gzip"},
        content_type="application/json",
    )

    assert missing_headers.status_code == 401
    assert wrong_media_type.status_code == 415
    assert compressed.status_code == 415


def test_receiver_enforces_body_size_limit(tmp_path):
    app = make_receiver(tmp_path)
    response = app.test_client().post(
        ENDPOINT,
        data=b"x" * (256 * 1024 + 1),
        content_type="application/json",
    )
    assert response.status_code == 413
    assert response.json["error"] == "PAYLOAD_TOO_LARGE"


def test_receiver_configuration_is_fail_closed():
    with pytest.raises(MonitoringReceiverConfigurationError, match="DATABASE_URL is required"):
        create_monitoring_receiver_app(database_url="", secret=SECRET)
    with pytest.raises(MonitoringReceiverConfigurationError, match="32 characters"):
        create_monitoring_receiver_app(database_url="sqlite:///:memory:", secret="short")
    with pytest.raises(MonitoringReceiverConfigurationError, match="between 30 and 600"):
        create_monitoring_receiver_app(
            database_url="sqlite:///:memory:",
            secret=SECRET,
            timestamp_tolerance_seconds=0,
        )
    assert IDEMPOTENCY_KEY_PATTERN.fullmatch("fraudlens-monitoring-notification-105")
    assert not IDEMPOTENCY_KEY_PATTERN.fullmatch("fraudlens-monitoring-notification-0")
