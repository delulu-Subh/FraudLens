"""Redis Streams consumer with DB-backed idempotency and transactional handler hooks."""

from __future__ import annotations

import hashlib
import importlib
import json
import time
from datetime import UTC, datetime
from typing import Any, Protocol
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from fraudlens.broker_resilience import (
    BrokerCircuitBreaker,
    BrokerCircuitOpen,
    BrokerCommandError,
    CircuitBreakingRedis,
)
from fraudlens.storage import ConsumedEventReceipt, Tenant, tenant_session


class StreamEventHandler(Protocol):
    """A handler must apply database effects using the supplied transaction session."""

    def handle_event(self, session, event: dict[str, Any]) -> None: ...


class ConsoleEventHandler:
    """Development-only sink that logs metadata without transaction payloads."""

    def handle_event(self, session, event: dict[str, Any]) -> None:
        print(
            json.dumps(
                {
                    "event_id": event["event_id"],
                    "tenant_id": event["tenant_id"],
                    "event_type": event["event_type"],
                    "disposition": "observed",
                },
                sort_keys=True,
            )
        )


class ConsumerEventError(ValueError):
    """Raised when a Redis Stream event violates the consumer contract."""


def load_event_handler(specification: str) -> StreamEventHandler:
    """Load an installed handler using module:factory syntax."""
    module_name, separator, attribute = specification.partition(":")
    if not separator or not module_name or not attribute:
        raise RuntimeError("FRAUDLENS_EVENT_HANDLER must use module:factory syntax.")
    module = importlib.import_module(module_name)
    factory = getattr(module, attribute, None)
    if factory is None:
        raise RuntimeError("Configured event handler factory was not found.")
    handler = factory() if callable(factory) else factory
    if not callable(getattr(handler, "handle_event", None)):
        raise RuntimeError("Configured event handler must implement handle_event(session, event).")
    return handler


def _decode_stream_event(message_id: str, fields: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(fields, dict):
        raise ConsumerEventError("Redis Stream message fields are invalid.")
    stream_entry_id = str(message_id or "")
    if not stream_entry_id or len(stream_entry_id) > 64 or "-" not in stream_entry_id:
        raise ConsumerEventError("Redis Stream entry ID is invalid.")
    raw_event_id = str(fields.get("event_id", ""))
    try:
        event_id = str(UUID(raw_event_id))
        if event_id != raw_event_id.lower():
            raise ValueError("Non-canonical event UUID.")
    except (TypeError, ValueError, AttributeError):
        raise ConsumerEventError("Stable outbox event ID is invalid.") from None
    try:
        tenant_id = int(fields.get("tenant_id", ""))
    except (TypeError, ValueError):
        raise ConsumerEventError("Redis Stream tenant ID is invalid.") from None
    if tenant_id < 1:
        raise ConsumerEventError("Redis Stream tenant ID is invalid.")
    event_type = fields.get("event_type")
    if not isinstance(event_type, str) or not event_type or len(event_type) > 80:
        raise ConsumerEventError("Redis Stream event type is invalid.")
    raw_payload = fields.get("payload")
    if not isinstance(raw_payload, str) or len(raw_payload.encode("utf-8")) > 1024 * 1024:
        raise ConsumerEventError("Redis Stream payload is missing or too large.")
    try:
        payload = json.loads(raw_payload)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ConsumerEventError("Redis Stream payload is invalid JSON.") from None
    if not isinstance(payload, dict):
        raise ConsumerEventError("Redis Stream payload must be a JSON object.")
    created_at = fields.get("created_at")
    if not isinstance(created_at, str) or not created_at:
        raise ConsumerEventError("Redis Stream created_at timestamp is missing.")
    try:
        parsed_created_at = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    except ValueError:
        raise ConsumerEventError("Redis Stream created_at timestamp is invalid.") from None
    if parsed_created_at.tzinfo is None or parsed_created_at.utcoffset() is None:
        raise ConsumerEventError("Redis Stream created_at timestamp must include a timezone.")
    try:
        canonical = json.dumps(
            {"event_type": event_type, "payload": payload},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise ConsumerEventError("Redis Stream payload cannot be canonicalized.") from None
    return {
        "event_id": event_id,
        "tenant_id": tenant_id,
        "event_type": event_type,
        "payload": payload,
        "created_at": parsed_created_at.astimezone(UTC).isoformat(),
        "payload_hash": hashlib.sha256(canonical).hexdigest(),
    }


def process_stream_event(
    session_factory,
    *,
    consumer_group: str,
    message_id: str,
    fields: dict[str, Any],
    handler: StreamEventHandler,
) -> str:
    """Apply one event and its idempotency receipt in one tenant-scoped DB transaction.

    Returns "processed" for a first delivery and "duplicate" for an already committed
    receipt. If the handler fails, no receipt is committed and the Redis message stays
    pending for retry.
    """
    if not consumer_group or len(consumer_group) > 80:
        raise ValueError("Consumer group name must be 1-80 characters.")
    event = _decode_stream_event(message_id, fields)
    tenant_id = event["tenant_id"]
    receipt_query = select(ConsumedEventReceipt).where(
        ConsumedEventReceipt.tenant_id == tenant_id,
        ConsumedEventReceipt.consumer_group == consumer_group,
        ConsumedEventReceipt.event_id == event["event_id"],
    )

    try:
        with tenant_session(session_factory, tenant_id) as session:
            tenant = session.get(Tenant, tenant_id)
            if tenant is None or not tenant.active:
                raise ConsumerEventError("Stream event tenant is missing or inactive.")
            receipt = session.scalar(receipt_query)
            if receipt is not None:
                if (
                    receipt.payload_hash != event["payload_hash"]
                    or receipt.event_type != event["event_type"]
                ):
                    raise ConsumerEventError(
                        "A previously processed stream event ID was reused with different content."
                    )
                return "duplicate"

            session.add(
                ConsumedEventReceipt(
                    tenant_id=tenant_id,
                    consumer_group=consumer_group,
                    event_id=event["event_id"],
                    event_type=event["event_type"],
                    payload_hash=event["payload_hash"],
                    processed_at=datetime.now(UTC),
                )
            )
            session.flush()
            handler.handle_event(session, event)
            session.commit()
            return "processed"
    except IntegrityError:
        # A competing consumer may have committed the unique receipt after our read.
        with tenant_session(session_factory, tenant_id) as session:
            receipt = session.scalar(receipt_query)
            if (
                receipt is not None
                and receipt.payload_hash == event["payload_hash"]
                and receipt.event_type == event["event_type"]
            ):
                return "duplicate"
        raise


def _ensure_consumer_group(redis_client, stream_name: str, group_name: str) -> None:
    try:
        redis_client.xgroup_create(stream_name, group_name, id="0-0", mkstream=True)
    except Exception as exc:
        if "BUSYGROUP" not in str(exc):
            raise


def _flatten_messages(responses) -> list[tuple[str, dict[str, Any]]]:
    messages: list[tuple[str, dict[str, Any]]] = []
    for _stream, stream_messages in responses or []:
        messages.extend(stream_messages or [])
    return messages


def consume_once(
    session_factory,
    redis_client,
    handler: StreamEventHandler,
    *,
    consumer_name: str,
    group_name: str = "fraudlens-workers",
    stream_name: str = "fraudlens:events",
    dead_letter_stream: str = "fraudlens:events:consumer-dead",
    batch_size: int = 100,
    block_ms: int = 1000,
    claim_idle_ms: int = 60_000,
    max_delivery_attempts: int = 8,
) -> dict[str, int]:
    """Claim stale pending messages, then read new messages and acknowledge only committed work."""
    if not consumer_name or len(consumer_name) > 80:
        raise ValueError("Consumer name must be 1-80 characters.")
    if not group_name or len(group_name) > 80:
        raise ValueError("Consumer group name must be 1-80 characters.")
    if batch_size < 1 or batch_size > 1000:
        raise ValueError("Consumer batch size must be between 1 and 1000.")
    if block_ms < 0 or block_ms > 30_000:
        raise ValueError("Consumer block time must be between 0 and 30000 milliseconds.")
    if claim_idle_ms < 1_000:
        raise ValueError("Consumer claim idle time must be at least 1000 milliseconds.")
    if max_delivery_attempts < 1:
        raise ValueError("Consumer max delivery attempts must be positive.")

    _ensure_consumer_group(redis_client, stream_name, group_name)
    claimed = redis_client.xautoclaim(
        stream_name,
        group_name,
        consumer_name,
        min_idle_time=claim_idle_ms,
        start_id="0-0",
        count=batch_size,
    )
    messages = list(claimed[1] or []) if isinstance(claimed, (tuple, list)) and len(claimed) >= 2 else []
    if not messages:
        responses = redis_client.xreadgroup(
            group_name,
            consumer_name,
            {stream_name: ">"},
            count=batch_size,
            block=block_ms or None,
        )
        messages = _flatten_messages(responses)

    result = {
        "received": len(messages),
        "processed": 0,
        "duplicates": 0,
        "acknowledged": 0,
        "dead_lettered": 0,
        "failed": 0,
    }
    for message_id, fields in messages:
        try:
            disposition = process_stream_event(
                session_factory,
                consumer_group=group_name,
                message_id=message_id,
                fields=fields,
                handler=handler,
            )
            result["processed" if disposition == "processed" else "duplicates"] += 1
            result["acknowledged"] += int(redis_client.xack(stream_name, group_name, message_id) > 0)
        except ConsumerEventError as exc:
            if _dead_letter(
                redis_client,
                dead_letter_stream,
                stream_name,
                group_name,
                consumer_name,
                message_id,
                fields,
                type(exc).__name__,
            ):
                result["dead_lettered"] += 1
                result["acknowledged"] += int(
                    redis_client.xack(stream_name, group_name, message_id) > 0
                )
            else:
                result["failed"] += 1
        except (BrokerCircuitOpen, BrokerCommandError):
            raise
        except Exception as exc:
            deliveries = _delivery_count(redis_client, stream_name, group_name, message_id)
            if deliveries >= max_delivery_attempts and _dead_letter(
                redis_client,
                dead_letter_stream,
                stream_name,
                group_name,
                consumer_name,
                message_id,
                fields,
                type(exc).__name__,
            ):
                result["dead_lettered"] += 1
                result["acknowledged"] += int(
                    redis_client.xack(stream_name, group_name, message_id) > 0
                )
            else:
                # Do not ACK transient handler failures. They remain pending for retry.
                result["failed"] += 1
    return result


def _delivery_count(redis_client, stream_name: str, group_name: str, message_id: str) -> int:
    """Return Redis's persistent delivery count for one pending entry."""
    try:
        pending = redis_client.xpending_range(
            stream_name,
            group_name,
            min=message_id,
            max=message_id,
            count=1,
        )
    except (BrokerCircuitOpen, BrokerCommandError):
        raise
    except Exception:
        return 0
    if not pending:
        return 0
    item = pending[0]
    value = item.get("times_delivered", item.get(b"times_delivered", 0))
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _dead_letter(
    redis_client,
    dead_letter_stream: str,
    source_stream: str,
    group_name: str,
    consumer_name: str,
    message_id: str,
    fields: dict[str, Any],
    error_type: str,
) -> bool:
    """Persist a minimal forensic record before a poison entry is acknowledged."""
    try:
        redis_client.xadd(
            dead_letter_stream,
            {
                "event_id": str(fields.get("event_id", "")),
                "stream_entry_id": str(message_id),
                "source_stream": source_stream,
                "consumer_group": group_name,
                "consumer_name": consumer_name,
                "error_type": error_type[:80],
                "failed_at": datetime.now(UTC).isoformat(),
                "original_fields": json.dumps(
                    fields,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                ),
            },
        )
        return True
    except (BrokerCircuitOpen, BrokerCommandError):
        raise
    except Exception:
        return False


def run_consumer(
    session_factory,
    redis_client,
    handler: StreamEventHandler,
    *,
    consumer_name: str,
    group_name: str = "fraudlens-workers",
    stream_name: str = "fraudlens:events",
    batch_size: int = 100,
    block_ms: int = 1000,
    claim_idle_ms: int = 60_000,
    max_delivery_attempts: int = 8,
    once: bool = False,
) -> None:
    """Run a supervised Redis Streams consumer process."""
    if not isinstance(redis_client, CircuitBreakingRedis):
        redis_client = CircuitBreakingRedis(
            redis_client,
            breaker=BrokerCircuitBreaker.from_env(),
        )
    while True:
        try:
            result = consume_once(
                session_factory,
                redis_client,
                handler,
                consumer_name=consumer_name,
                group_name=group_name,
                stream_name=stream_name,
                batch_size=batch_size,
                block_ms=block_ms,
                claim_idle_ms=claim_idle_ms,
                max_delivery_attempts=max_delivery_attempts,
            )
        except (BrokerCircuitOpen, BrokerCommandError) as exc:
            print(
                json.dumps(
                    {"broker_status": "degraded", "error": type(exc).__name__},
                    sort_keys=True,
                )
            )
            if once:
                return
            time.sleep(0.5)
            continue
        if result["received"]:
            print(json.dumps(result, sort_keys=True))
        if once:
            return
        if not result["received"]:
            time.sleep(0.5)
