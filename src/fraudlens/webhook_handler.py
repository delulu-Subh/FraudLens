"""Signed HTTPS webhook sink for FraudLens outbox events.

Delivery remains at-least-once. The receiver MUST persist and deduplicate
Idempotency-Key before applying any side effect.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import requests


class WebhookDeliveryError(RuntimeError):
    """Raised when the downstream webhook cannot accept a FraudLens event."""


def _canonical_event(event: dict[str, Any]) -> tuple[str, bytes]:
    if not isinstance(event, dict):
        raise WebhookDeliveryError("Webhook event is invalid.")
    try:
        event_id = str(UUID(str(event["event_id"])))
    except (KeyError, TypeError, ValueError, AttributeError):
        raise WebhookDeliveryError("Webhook event ID is invalid.") from None
    if event_id != str(event.get("event_id", "")).lower():
        raise WebhookDeliveryError("Webhook event ID is not canonical.")
    tenant_id = event.get("tenant_id")
    if isinstance(tenant_id, bool) or not isinstance(tenant_id, int) or tenant_id < 1:
        raise WebhookDeliveryError("Webhook tenant ID is invalid.")
    event_type = event.get("event_type")
    if not isinstance(event_type, str) or not event_type or len(event_type) > 80:
        raise WebhookDeliveryError("Webhook event type is invalid.")
    payload = event.get("payload")
    if not isinstance(payload, dict):
        raise WebhookDeliveryError("Webhook event payload must be an object.")
    envelope = {
        "event_id": event_id,
        "tenant_id": tenant_id,
        "event_type": event_type,
        "created_at": event.get("created_at"),
        "payload": payload,
    }
    try:
        body = json.dumps(
            envelope,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise WebhookDeliveryError("Webhook event cannot be serialized safely.") from None
    if len(body) > 256 * 1024:
        raise WebhookDeliveryError("Webhook event exceeds the 256 KiB delivery limit.")
    return event_id, body


class SignedWebhookEventHandler:
    """POST compact events using HMAC-SHA256 and a stable downstream idempotency key."""

    def __init__(
        self,
        *,
        url: str,
        secret: str,
        timeout_seconds: float = 5.0,
        request_post=None,
    ) -> None:
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError(
                "FRAUDLENS_EVENT_WEBHOOK_URL must be HTTPS without credentials, query or fragment."
            )
        if not isinstance(secret, str) or len(secret) < 32:
            raise RuntimeError(
                "FRAUDLENS_EVENT_WEBHOOK_SECRET must contain at least 32 characters."
            )
        try:
            timeout = float(timeout_seconds)
        except (TypeError, ValueError):
            raise RuntimeError("Webhook timeout must be numeric.") from None
        if not 0.5 <= timeout <= 15:
            raise RuntimeError("Webhook timeout must be between 0.5 and 15 seconds.")
        self.url = url
        self.secret = secret.encode("utf-8")
        self.timeout_seconds = timeout
        self.request_post = request_post or requests.post

    def handle_event(self, session, event: dict[str, Any]) -> None:
        # The database session is intentionally unused: the receipt and this
        # handler invocation share the caller's transaction, but HTTP effects
        # cannot be rolled back. The receiver must dedupe Idempotency-Key.
        _ = session
        event_id, body = _canonical_event(event)
        signature = hmac.new(self.secret, body, hashlib.sha256).hexdigest()
        response = None
        try:
            response = self.request_post(
                self.url,
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Cache-Control": "no-store",
                    "Idempotency-Key": event_id,
                    "X-FraudLens-Event-ID": event_id,
                    "X-FraudLens-Signature": f"sha256={signature}",
                },
                timeout=(3.0, self.timeout_seconds),
                verify=True,
                allow_redirects=False,
                stream=True,
            )
            if response.status_code < 200 or response.status_code >= 300:
                raise WebhookDeliveryError(
                    f"Downstream webhook returned HTTP {int(response.status_code)}."
                )
        except WebhookDeliveryError:
            raise
        except (requests.RequestException, OSError, ValueError):
            # Never surface connector exception text; it can include URLs or headers.
            raise WebhookDeliveryError("Downstream webhook delivery failed.") from None
        finally:
            if response is not None:
                try:
                    response.close()
                except Exception:
                    raise WebhookDeliveryError(
                        "Downstream webhook response cleanup failed."
                    ) from None


def create_webhook_event_handler() -> SignedWebhookEventHandler:
    """Factory for FRAUDLENS_EVENT_HANDLER=fraudlens.webhook_handler:create_webhook_event_handler."""
    raw_timeout = os.getenv("FRAUDLENS_EVENT_WEBHOOK_TIMEOUT_SECONDS", "5")
    try:
        timeout = float(raw_timeout)
    except ValueError:
        raise RuntimeError("FRAUDLENS_EVENT_WEBHOOK_TIMEOUT_SECONDS must be numeric.") from None
    return SignedWebhookEventHandler(
        url=os.getenv("FRAUDLENS_EVENT_WEBHOOK_URL", ""),
        secret=os.getenv("FRAUDLENS_EVENT_WEBHOOK_SECRET", ""),
        timeout_seconds=timeout,
    )
