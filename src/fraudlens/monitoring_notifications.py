"""Signed, retryable webhook delivery for matured-label monitoring alerts."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit
from uuid import uuid4

import requests
from sqlalchemy import or_, select

from fraudlens.storage import ModelMonitoringNotification, tenant_session

MAX_NOTIFICATION_ATTEMPTS = 8
MAX_NOTIFICATION_BATCH_SIZE = 100
MAX_NOTIFICATION_TIMEOUT_SECONDS = 15.0


class MonitoringWebhookConfigurationError(ValueError):
    """Raised when an operator-supplied webhook destination is unsafe or incomplete."""


def validate_monitoring_webhook(url: str | None, secret: str | None) -> bool:
    """Validate opt-in HTTPS webhook configuration; return False when fully disabled."""
    if not url and not secret:
        return False
    if not url or not secret:
        raise MonitoringWebhookConfigurationError(
            "Both FRAUDLENS_MONITORING_WEBHOOK_URL and FRAUDLENS_MONITORING_WEBHOOK_SECRET are required."
        )
    if len(url) > 2048 or len(secret) < 32:
        raise MonitoringWebhookConfigurationError(
            "Monitoring webhook URL is too long or its signing secret is shorter than 32 characters."
        )
    parsed = urlsplit(url)
    hostname = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        raise MonitoringWebhookConfigurationError(
            "Monitoring webhook URL contains an invalid port."
        ) from None
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or port not in (None, 443)
        or hostname.lower() in {"localhost", "localhost.localdomain"}
        or hostname.lower().endswith((".local", ".internal", ".localhost"))
    ):
        raise MonitoringWebhookConfigurationError(
            "Monitoring webhook URL must be an HTTPS endpoint on the default port without credentials, query or fragment."
        )
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None and (
        address.is_private or address.is_loopback or address.is_link_local
        or address.is_multicast or address.is_reserved or address.is_unspecified
    ):
        raise MonitoringWebhookConfigurationError(
            "Monitoring webhook URL cannot target a private, local or reserved IP address."
        )
    return True


def _send_signed_webhook(
    *,
    url: str,
    secret: str,
    notification_id: int,
    payload: dict,
    timeout_seconds: float,
) -> None:
    body = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    timestamp = str(int(time.time()))
    signed_message = timestamp.encode("ascii") + b"." + body
    signature = hmac.new(
        secret.encode("utf-8"),
        signed_message,
        hashlib.sha256,
    ).hexdigest()
    response = requests.post(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "FraudLens-Monitoring/1.0",
            "X-FraudLens-Timestamp": timestamp,
            "X-FraudLens-Signature": f"v1={signature}",
            "Idempotency-Key": f"fraudlens-monitoring-notification-{notification_id}",
        },
        timeout=(3.0, timeout_seconds),
        allow_redirects=False,
        verify=True,
    )
    if not 200 <= response.status_code < 300:
        raise RuntimeError(f"HTTP_{response.status_code}")


def deliver_due_monitoring_notifications(
    session_factory,
    *,
    tenant_id: int,
    webhook_url: str | None,
    webhook_secret: str | None,
    batch_size: int = 25,
    timeout_seconds: float = 5.0,
    max_attempts: int = MAX_NOTIFICATION_ATTEMPTS,
    now: datetime | None = None,
) -> dict:
    """Claim tenant deliveries, send signed notifications, and retry failures safely."""
    enabled = validate_monitoring_webhook(webhook_url, webhook_secret)
    if not enabled:
        return {
            "enabled": False,
            "claimed": 0,
            "sent": 0,
            "retried": 0,
            "dead": 0,
        }
    if not isinstance(batch_size, int) or not 1 <= batch_size <= MAX_NOTIFICATION_BATCH_SIZE:
        raise ValueError("Notification batch size must be between 1 and 100.")
    if not isinstance(timeout_seconds, (int, float)) or not 0.5 <= timeout_seconds <= MAX_NOTIFICATION_TIMEOUT_SECONDS:
        raise ValueError("Monitoring webhook timeout must be between 0.5 and 15 seconds.")
    if not isinstance(max_attempts, int) or not 1 <= max_attempts <= 20:
        raise ValueError("Notification max attempts must be between 1 and 20.")
    if not isinstance(tenant_id, int) or isinstance(tenant_id, bool) or tenant_id < 1:
        raise ValueError("A valid tenant ID is required.")

    moment = now or datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    else:
        moment = moment.astimezone(UTC)

    claimed: list[tuple[int, str, dict, int]] = []
    with tenant_session(session_factory, tenant_id) as session:
        eligible = or_(
            (
                (ModelMonitoringNotification.status == "PENDING")
                & (ModelMonitoringNotification.available_at <= moment)
            ),
            (
                (ModelMonitoringNotification.status == "PROCESSING")
                & (ModelMonitoringNotification.lease_until <= moment)
            ),
        )
        rows = session.scalars(
            select(ModelMonitoringNotification)
            .where(
                ModelMonitoringNotification.tenant_id == tenant_id,
                eligible,
            )
            .order_by(ModelMonitoringNotification.id.asc())
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        ).all()
        for row in rows:
            lease_token = str(uuid4())
            row.status = "PROCESSING"
            row.lease_token = lease_token
            row.lease_until = moment + timedelta(seconds=60)
            row.attempts += 1
            claimed.append((row.id, lease_token, row.payload, row.attempts))
        session.commit()

    sent = retried = dead = 0
    for notification_id, lease_token, payload, attempts in claimed:
        error_code = None
        try:
            _send_signed_webhook(
                url=webhook_url or "",
                secret=webhook_secret or "",
                notification_id=notification_id,
                payload=payload,
                timeout_seconds=float(timeout_seconds),
            )
        except requests.Timeout:
            error_code = "TIMEOUT"
        except requests.ConnectionError:
            error_code = "CONNECTION_ERROR"
        except requests.RequestException:
            error_code = "REQUEST_ERROR"
        except RuntimeError as exc:
            error_code = str(exc)[:80]
        except (TypeError, ValueError):
            error_code = "INVALID_NOTIFICATION"
        except Exception:
            # Never persist exception text: HTTP clients can include credentials or URLs.
            error_code = "DELIVERY_ERROR"

        with tenant_session(session_factory, tenant_id) as session:
            row = session.scalar(
                select(ModelMonitoringNotification)
                .where(
                    ModelMonitoringNotification.id == notification_id,
                    ModelMonitoringNotification.tenant_id == tenant_id,
                    ModelMonitoringNotification.status == "PROCESSING",
                    ModelMonitoringNotification.lease_token == lease_token,
                )
                .with_for_update()
            )
            if row is None:
                continue
            row.lease_token = None
            row.lease_until = None
            if error_code is None:
                row.status = "SENT"
                row.sent_at = datetime.now(UTC)
                row.last_error = None
                sent += 1
            else:
                row.last_error = error_code
                if attempts >= max_attempts:
                    row.status = "DEAD"
                    dead += 1
                else:
                    row.status = "PENDING"
                    delay = min(3600, 30 * (2 ** min(attempts - 1, 7)))
                    row.available_at = datetime.now(UTC) + timedelta(seconds=delay)
                    retried += 1
            session.commit()

    return {
        "enabled": True,
        "claimed": len(claimed),
        "sent": sent,
        "retried": retried,
        "dead": dead,
    }
