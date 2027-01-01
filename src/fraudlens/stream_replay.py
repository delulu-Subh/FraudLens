"""Explicit single-record replay from publisher and consumer dead-letter streams."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from fraudlens.storage import OutboxEvent, tenant_session
from fraudlens.stream_consumer import ConsumerEventError, _decode_stream_event

PUBLISHER_DLQ = "fraudlens:events:dead"
CONSUMER_DLQ = "fraudlens:events:consumer-dead"
SOURCE_STREAMS = {PUBLISHER_DLQ, CONSUMER_DLQ}
TARGET_STREAM = "fraudlens:events"


class DeadLetterReplayError(ValueError):
    """Raised when a dead-letter event is unsafe or unavailable to replay."""


def replay_dead_letter(
    session_factory,
    redis_client,
    *,
    source_stream: str,
    message_id: str,
) -> dict[str, Any]:
    """Replay one validated DLQ item to the main stream; retain the original DLQ entry.

    Publisher DLQ replay also locks the matching tenant outbox row and transitions
    dead -> published in the same SQL transaction that surrounds XADD. A crash
    after XADD and before commit can still duplicate delivery, so the stable
    outbox UUID remains the idempotency key.

    Consumer DLQ replay republishes the original fields captured before the
    consumer ACKed the poison message. It does not mutate the publisher row.
    """
    if source_stream not in SOURCE_STREAMS:
        raise DeadLetterReplayError("Only the two FraudLens dead-letter streams can be replayed.")
    if (
        not isinstance(message_id, str)
        or not message_id
        or len(message_id) > 64
        or "-" not in message_id
        or any(character.isspace() for character in message_id)
    ):
        raise DeadLetterReplayError("A valid Redis Stream dead-letter entry ID is required.")

    records = redis_client.xrange(
        source_stream,
        min=message_id,
        max=message_id,
        count=1,
    )
    if not records:
        raise DeadLetterReplayError("The requested dead-letter entry was not found.")
    stored_message_id, dead_fields = records[0]
    if str(stored_message_id) != message_id or not isinstance(dead_fields, dict):
        raise DeadLetterReplayError("The dead-letter entry could not be verified.")

    if source_stream == CONSUMER_DLQ:
        raw_original = dead_fields.get("original_fields")
        if not isinstance(raw_original, str) or len(raw_original.encode("utf-8")) > 1_100_000:
            raise DeadLetterReplayError("Consumer DLQ entry is missing its original message fields.")
        try:
            original_fields = json.loads(raw_original)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise DeadLetterReplayError("Consumer DLQ original message is invalid JSON.") from None
        if not isinstance(original_fields, dict):
            raise DeadLetterReplayError("Consumer DLQ original message must be an object.")
        if dead_fields.get("source_stream") != TARGET_STREAM:
            raise DeadLetterReplayError("Consumer DLQ source stream is not the FraudLens main event stream.")
        if str(original_fields.get("event_id", "")) != str(dead_fields.get("event_id", "")):
            raise DeadLetterReplayError("Consumer DLQ stable event ID does not match original fields.")
        try:
            event = _decode_stream_event("1700000000000-0", original_fields)
        except ConsumerEventError as exc:
            raise DeadLetterReplayError(str(exc)) from None
        new_stream_id = redis_client.xadd(TARGET_STREAM, original_fields)
    else:
        required = ("event_id", "tenant_id", "event_type", "payload", "created_at")
        if any(not isinstance(dead_fields.get(key), str) for key in required):
            raise DeadLetterReplayError(
                "Publisher DLQ entry lacks the original event ID, tenant, type, payload or timestamp."
            )
        original_fields = {key: dead_fields[key] for key in required}
        try:
            event = _decode_stream_event("1700000000000-0", original_fields)
        except ConsumerEventError as exc:
            raise DeadLetterReplayError(str(exc)) from None

        # The source row and the reconstructed message must still agree before XADD.
        with tenant_session(session_factory, event["tenant_id"]) as session:
            row = session.scalar(
                select(OutboxEvent)
                .where(
                    OutboxEvent.id == event["event_id"],
                    OutboxEvent.tenant_id == event["tenant_id"],
                )
                .with_for_update()
            )
            if row is None or row.status != "dead":
                raise DeadLetterReplayError(
                    "The source outbox row is missing or no longer marked dead."
                )
            stored_created_at = row.created_at
            if stored_created_at.tzinfo is None:
                stored_created_at = stored_created_at.replace(tzinfo=UTC)
            else:
                stored_created_at = stored_created_at.astimezone(UTC)
            if (
                row.event_type != event["event_type"]
                or row.payload != event["payload"]
                or stored_created_at.isoformat() != event["created_at"]
            ):
                raise DeadLetterReplayError(
                    "Publisher DLQ payload or timestamp does not match the persisted outbox record."
                )
            new_stream_id = redis_client.xadd(TARGET_STREAM, original_fields)
            row.status = "published"
            row.published_at = datetime.now(UTC)
            row.lease_until = None
            row.lease_token = None
            row.last_error = None
            session.commit()

    return {
        "source_stream": source_stream,
        "source_message_id": message_id,
        "target_stream": TARGET_STREAM,
        "new_stream_entry_id": str(new_stream_id),
        "event_id": event["event_id"],
        "tenant_id": event["tenant_id"],
    }
