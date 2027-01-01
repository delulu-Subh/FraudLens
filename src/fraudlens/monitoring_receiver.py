"""Reference receiver for signed matured-label monitoring webhook deliveries.

The receiver stores a durable idempotency receipt before returning 2xx. It does
not perform payment actions or silently fan alerts into third-party systems.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from flask import Flask, jsonify, request
from sqlalchemy import (
    JSON,
    BigInteger,
    Column,
    DateTime,
    Integer,
    MetaData,
    String,
    Table,
    create_engine,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from werkzeug.exceptions import RequestEntityTooLarge

MAX_RECEIVER_BODY_BYTES = 256 * 1024
DEFAULT_TIMESTAMP_TOLERANCE_SECONDS = 300
MAX_TIMESTAMP_TOLERANCE_SECONDS = 600
IDEMPOTENCY_KEY_PATTERN = re.compile(r"fraudlens-monitoring-notification-([1-9][0-9]{0,18})")
SIGNATURE_PATTERN = re.compile(r"v1=([a-fA-F0-9]{64})")
DIGEST_PATTERN = re.compile(r"[a-fA-F0-9]{64}")
ALLOWED_SEVERITIES = {"critical", "warning", "info"}
ALLOWED_ALERT_STATUSES = {"OPEN", "ACKNOWLEDGED", "RESOLVED"}

class MonitoringReceiverConfigurationError(ValueError):
    """Raised when receiver secrets or durable storage are not configured safely."""


metadata = MetaData()
monitoring_webhook_receipts = Table(
    "monitoring_webhook_receipts",
    metadata,
    Column("idempotency_key", String(96), primary_key=True),
    Column("payload_sha256", String(64), nullable=False),
    Column("tenant_id", Integer, nullable=False),
    Column("alert_id", Integer, nullable=False),
    Column("notification_type", String(16), nullable=False),
    Column("signature_timestamp", BigInteger, nullable=False),
    Column("payload", JSON, nullable=False),
    Column("received_at", DateTime(timezone=True), nullable=False),
)


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object key.")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def _positive_integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _validate_notification(payload: Any) -> tuple[int, int, str] | None:
    if not isinstance(payload, dict):
        return None
    if payload.get("schema") != "fraudlens.monitoring.alert.v1":
        return None
    notification_type = payload.get("notification_type")
    if notification_type not in {"opened", "repeated"}:
        return None
    tenant_id = payload.get("tenant_id")
    if not _positive_integer(tenant_id):
        return None
    environment = payload.get("environment")
    if not isinstance(environment, str) or not environment or len(environment) > 40:
        return None
    model_version = payload.get("model_version")
    if model_version is not None and (
        not isinstance(model_version, str) or len(model_version) > 128
    ):
        return None
    scope = payload.get("notification_idempotency_scope")
    if not isinstance(scope, str) or not scope or len(scope) > 160:
        return None

    alert = payload.get("alert")
    if not isinstance(alert, dict):
        return None
    alert_id = alert.get("id")
    if not _positive_integer(alert_id):
        return None
    code = alert.get("code")
    if not isinstance(code, str) or not code or len(code) > 80:
        return None
    if alert.get("severity") not in ALLOWED_SEVERITIES:
        return None
    if alert.get("status") not in ALLOWED_ALERT_STATUSES:
        return None
    if not _positive_integer(alert.get("occurrence_count")):
        return None
    if not isinstance(alert.get("details"), dict):
        return None

    run = payload.get("monitoring_run")
    if not isinstance(run, dict):
        return None
    run_id = run.get("id")
    report_digest = run.get("report_sha256")
    evaluated_at = run.get("evaluated_at")
    if not isinstance(run_id, str) or not run_id or len(run_id) > 64:
        return None
    if not isinstance(report_digest, str) or not DIGEST_PATTERN.fullmatch(report_digest):
        return None
    if not isinstance(evaluated_at, str) or not evaluated_at or len(evaluated_at) > 64:
        return None
    if not isinstance(run.get("status"), str) or len(run["status"]) > 40:
        return None
    return tenant_id, alert_id, notification_type


def create_monitoring_receiver_app(
    *,
    database_url: str,
    secret: str,
    timestamp_tolerance_seconds: int = DEFAULT_TIMESTAMP_TOLERANCE_SECONDS,
    clock: Callable[[], float] | None = None,
    create_schema: bool = False,
) -> Flask:
    """Create the receiver app with HMAC and persistent idempotency checks.

    create_schema is intended for local demos and tests. Production should run
    the explicit init command with a migrator identity, then run the web process
    with DML-only database permissions.
    """
    if not isinstance(database_url, str) or not database_url.strip():
        raise MonitoringReceiverConfigurationError(
            "FRAUDLENS_MONITORING_RECEIVER_DATABASE_URL is required."
        )
    if not isinstance(secret, str) or len(secret) < 32:
        raise MonitoringReceiverConfigurationError(
            "FRAUDLENS_MONITORING_RECEIVER_SECRET must contain at least 32 characters."
        )
    if (
        not isinstance(timestamp_tolerance_seconds, int)
        or isinstance(timestamp_tolerance_seconds, bool)
        or not 30 <= timestamp_tolerance_seconds <= MAX_TIMESTAMP_TOLERANCE_SECONDS
    ):
        raise MonitoringReceiverConfigurationError(
            "Timestamp tolerance must be between 30 and 600 seconds."
        )

    engine_kwargs: dict[str, Any] = {"pool_pre_ping": True}
    if database_url.startswith("sqlite:"):
        engine_kwargs["connect_args"] = {"check_same_thread": False}
    try:
        engine = create_engine(database_url, **engine_kwargs)
    except (TypeError, ValueError):
        raise MonitoringReceiverConfigurationError(
            "The receiver database URL is invalid."
        ) from None
    if create_schema:
        metadata.create_all(engine)

    app = Flask("fraudlens-monitoring-webhook-receiver")
    app.config["MAX_CONTENT_LENGTH"] = MAX_RECEIVER_BODY_BYTES
    app.extensions["fraudlens_monitoring_receiver_engine"] = engine
    app.extensions["fraudlens_monitoring_receiver_table"] = monitoring_webhook_receipts
    signing_secret = secret.encode("utf-8")
    current_time = clock or time.time

    @app.errorhandler(RequestEntityTooLarge)
    def receiver_body_too_large(_error):
        return jsonify({"error": "PAYLOAD_TOO_LARGE"}), 413

    @app.get("/health/live")
    def receiver_liveness():
        return jsonify({"status": "ok"}), 200

    @app.get("/health/ready")
    def receiver_readiness():
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
                connection.execute(select(monitoring_webhook_receipts.c.idempotency_key).limit(0))
        except Exception:
            return jsonify({"status": "unavailable"}), 503
        return jsonify({"status": "ready"}), 200

    @app.post("/webhooks/fraudlens/monitoring")
    def receive_monitoring_notification():
        if request.mimetype != "application/json":
            return jsonify({"error": "JSON_REQUIRED"}), 415
        if request.headers.get("Content-Encoding", "identity").lower() != "identity":
            return jsonify({"error": "CONTENT_ENCODING_UNSUPPORTED"}), 415
        if request.content_length is not None and request.content_length > MAX_RECEIVER_BODY_BYTES:
            return jsonify({"error": "PAYLOAD_TOO_LARGE"}), 413

        timestamp_text = request.headers.get("X-FraudLens-Timestamp", "")
        signature_text = request.headers.get("X-FraudLens-Signature", "")
        idempotency_key = request.headers.get("Idempotency-Key", "")
        key_match = IDEMPOTENCY_KEY_PATTERN.fullmatch(idempotency_key)
        signature_match = SIGNATURE_PATTERN.fullmatch(signature_text)
        if (
            not re.fullmatch(r"[0-9]{1,12}", timestamp_text)
            or key_match is None
            or signature_match is None
        ):
            return jsonify({"error": "INVALID_SIGNATURE_HEADERS"}), 401

        try:
            signed_at = int(timestamp_text)
            now = int(current_time())
        except (TypeError, ValueError, OverflowError):
            return jsonify({"error": "INVALID_SIGNATURE_TIMESTAMP"}), 401
        if abs(now - signed_at) > timestamp_tolerance_seconds:
            return jsonify({"error": "SIGNATURE_TIMESTAMP_OUT_OF_RANGE"}), 401

        raw_body = request.get_data(cache=True, as_text=False)
        if not raw_body or len(raw_body) > MAX_RECEIVER_BODY_BYTES:
            return jsonify({"error": "INVALID_PAYLOAD_SIZE"}), 400
        signed_message = timestamp_text.encode("ascii") + b"." + raw_body
        expected_signature = hmac.new(
            signing_secret,
            signed_message,
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected_signature, signature_match.group(1).lower()):
            return jsonify({"error": "SIGNATURE_VERIFICATION_FAILED"}), 401

        try:
            payload = json.loads(
                raw_body.decode("utf-8"),
                object_pairs_hook=_no_duplicate_keys,
                parse_constant=_reject_json_constant,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return jsonify({"error": "INVALID_JSON_PAYLOAD"}), 400

        validated = _validate_notification(payload)
        if validated is None:
            return jsonify({"error": "INVALID_MONITORING_NOTIFICATION"}), 400
        tenant_id, alert_id, notification_type = validated
        try:
            payload_digest = hashlib.sha256(raw_body).hexdigest()
            receipt_values = {
                "idempotency_key": idempotency_key,
                "payload_sha256": payload_digest,
                "tenant_id": tenant_id,
                "alert_id": alert_id,
                "notification_type": notification_type,
                "signature_timestamp": signed_at,
                "payload": payload,
                "received_at": datetime.now(UTC),
            }
            with engine.begin() as connection:
                if engine.dialect.name == "sqlite":
                    statement = sqlite_insert(monitoring_webhook_receipts).values(
                        **receipt_values
                    ).on_conflict_do_nothing(
                        index_elements=[monitoring_webhook_receipts.c.idempotency_key]
                    )
                elif engine.dialect.name == "postgresql":
                    statement = postgresql_insert(monitoring_webhook_receipts).values(
                        **receipt_values
                    ).on_conflict_do_nothing(
                        index_elements=[monitoring_webhook_receipts.c.idempotency_key]
                    )
                else:
                    return jsonify({"error": "DATABASE_DIALECT_UNSUPPORTED"}), 503
                inserted = connection.execute(statement).rowcount == 1
                if inserted:
                    status = "accepted"
                else:
                    existing = connection.execute(
                        select(monitoring_webhook_receipts.c.payload_sha256).where(
                            monitoring_webhook_receipts.c.idempotency_key == idempotency_key
                        )
                    ).scalar_one_or_none()
                    if existing is None:
                        return jsonify({"error": "RECEIPT_NOT_CONFIRMED"}), 503
                    if not hmac.compare_digest(existing, payload_digest):
                        return jsonify({"error": "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT"}), 409
                    status = "duplicate"
        except Exception:
            app.logger.error("Monitoring webhook receipt could not be committed.")
            return jsonify({"error": "RECEIPT_STORAGE_UNAVAILABLE"}), 503

        response_code = 202 if status == "accepted" else 200
        return jsonify(
            {
                "status": status,
                "idempotency_key": idempotency_key,
                "receipt_durable": True,
            }
        ), response_code

    return app


def _database_url_from_environment() -> str:
    value = os.getenv("FRAUDLENS_MONITORING_RECEIVER_DATABASE_URL", "")
    if not value.strip():
        raise MonitoringReceiverConfigurationError(
            "Set FRAUDLENS_MONITORING_RECEIVER_DATABASE_URL before starting the receiver."
        )
    return value


def _secret_from_environment() -> str:
    value = os.getenv("FRAUDLENS_MONITORING_RECEIVER_SECRET", "")
    if len(value) < 32:
        raise MonitoringReceiverConfigurationError(
            "Set FRAUDLENS_MONITORING_RECEIVER_SECRET to a 32+ character secret shared with the sender."
        )
    return value


def create_app() -> Flask:
    """WSGI factory for Gunicorn: fraudlens.monitoring_receiver:create_app."""
    return create_monitoring_receiver_app(
        database_url=_database_url_from_environment(),
        secret=_secret_from_environment(),
    )


def init_db_main() -> None:
    """Create the receiver receipt table with the configured migrator URL."""
    database_url = _database_url_from_environment()
    engine_kwargs: dict[str, Any] = {"pool_pre_ping": True}
    if database_url.startswith("sqlite:"):
        engine_kwargs["connect_args"] = {"check_same_thread": False}
    try:
        engine = create_engine(database_url, **engine_kwargs)
        metadata.create_all(engine)
    except Exception:
        raise MonitoringReceiverConfigurationError(
            "Receiver schema initialization failed; verify the migration database and privileges."
        ) from None
    finally:
        if "engine" in locals():
            engine.dispose()


def main() -> None:
    """Run the development server; production should use Gunicorn behind HTTPS."""
    app = create_app()
    host = os.getenv("FRAUDLENS_MONITORING_RECEIVER_HOST", "127.0.0.1")
    try:
        port = int(os.getenv("FRAUDLENS_MONITORING_RECEIVER_PORT", "8081"))
    except ValueError:
        raise MonitoringReceiverConfigurationError(
            "FRAUDLENS_MONITORING_RECEIVER_PORT must be an integer."
        ) from None
    if not 1 <= port <= 65535:
        raise MonitoringReceiverConfigurationError(
            "FRAUDLENS_MONITORING_RECEIVER_PORT must be between 1 and 65535."
        )
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    main()
