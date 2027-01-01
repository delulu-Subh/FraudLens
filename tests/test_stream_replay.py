from __future__ import annotations

import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import select

from fraudlens.storage import OutboxEvent, init_database, record_realtime_transaction
from fraudlens.stream_replay import (
    CONSUMER_DLQ,
    PUBLISHER_DLQ,
    DeadLetterReplayError,
    replay_dead_letter,
)


class FakeRedisReplay:
    def __init__(self, messages):
        self.messages = messages
        self.published: list[tuple[str, dict]] = []

    def xrange(self, stream, min, max, count=1):
        rows = self.messages.get(stream, [])
        return [(message_id, fields) for message_id, fields in rows if message_id == min][:count]

    def xadd(self, stream, fields):
        new_id = f"180000000000{len(self.published)}-0"
        self.published.append((stream, dict(fields)))
        return new_id


def _score():
    return {
        "model_name": "replay-test-model",
        "model_score": 0.98,
        "risk_percentile": 99.0,
        "risk_tier": "HIGH",
        "payload": {"Amount": 50.0},
    }


def _outbox_event(session_factory):
    with session_factory() as session:
        event, _case = record_realtime_transaction(
            session,
            transaction_ref="t1:paaaaaaaaaaaaaaaa:replay-test",
            scored_row=_score(),
            tenant_id=1,
            producer_id="a" * 16,
            event_time=datetime.now(UTC).isoformat(),
            schema_version="replay-v1",
        )
    with session_factory() as session:
        row = session.scalar(select(OutboxEvent))
        row.status = "dead"
        row.last_error = "ConnectionError"
        session.commit()
        stored_created_at = row.created_at
        if stored_created_at.tzinfo is None:
            stored_created_at = stored_created_at.replace(tzinfo=UTC)
        else:
            stored_created_at = stored_created_at.astimezone(UTC)
        return (
            row.id,
            row.tenant_id,
            row.event_type,
            row.payload,
            event.id,
            stored_created_at.isoformat(),
        )


def test_publisher_dlq_replay_requeues_event_and_marks_outbox_published():
    sessions = init_database("sqlite:///:memory:")
    outbox_id, tenant_id, event_type, payload, _event_id, created_at = _outbox_event(sessions)
    dead_message_id = "1800000000000-0"
    dead_fields = {
        "event_id": outbox_id,
        "tenant_id": str(tenant_id),
        "event_type": event_type,
        "payload": json.dumps(payload, sort_keys=True, separators=(",", ":")),
        "created_at": created_at,
        "attempts": "8",
        "last_error": "ConnectionError",
        "failed_at": datetime.now(UTC).isoformat(),
    }
    redis = FakeRedisReplay({PUBLISHER_DLQ: [(dead_message_id, dead_fields)]})

    result = replay_dead_letter(
        sessions,
        redis,
        source_stream=PUBLISHER_DLQ,
        message_id=dead_message_id,
    )

    assert result["event_id"] == outbox_id
    assert result["tenant_id"] == tenant_id
    assert result["target_stream"] == "fraudlens:events"
    assert redis.published[0][1]["event_id"] == outbox_id
    with sessions() as session:
        row = session.get(OutboxEvent, outbox_id)
        assert row.status == "published"
        assert row.published_at is not None
        assert row.last_error is None


def test_consumer_dlq_replay_restores_original_message_fields():
    sessions = init_database("sqlite:///:memory:")
    event_id = str(uuid4())
    created_at = datetime.now(UTC).isoformat()
    original_fields = {
        "event_id": event_id,
        "tenant_id": "1",
        "event_type": "transaction.scored",
        "payload": json.dumps({"risk_tier": "HIGH"}),
        "created_at": created_at,
    }
    dead_message_id = "1800000000001-0"
    dead_fields = {
        "event_id": event_id,
        "stream_entry_id": "1700000000000-0",
        "source_stream": "fraudlens:events",
        "consumer_group": "fraudlens-workers",
        "consumer_name": "worker-a",
        "error_type": "RuntimeError",
        "failed_at": datetime.now(UTC).isoformat(),
        "original_fields": json.dumps(original_fields, sort_keys=True),
    }
    redis = FakeRedisReplay({CONSUMER_DLQ: [(dead_message_id, dead_fields)]})

    result = replay_dead_letter(
        sessions,
        redis,
        source_stream=CONSUMER_DLQ,
        message_id=dead_message_id,
    )

    assert result["event_id"] == event_id
    assert redis.published[0] == ("fraudlens:events", original_fields)


@pytest.mark.parametrize("source", ["fraudlens:events", "arbitrary-stream"])
def test_replay_rejects_non_dlq_source_streams(source):
    sessions = init_database("sqlite:///:memory:")
    redis = FakeRedisReplay({})
    with pytest.raises(DeadLetterReplayError, match="dead-letter streams"):
        replay_dead_letter(
            sessions,
            redis,
            source_stream=source,
            message_id="1800000000000-0",
        )


def test_replay_rejects_invalid_or_missing_dlq_payload_without_publishing():
    sessions = init_database("sqlite:///:memory:")
    event_id = str(uuid4())
    dead_message_id = "1800000000002-0"
    redis = FakeRedisReplay(
        {
            CONSUMER_DLQ: [
                (
                    dead_message_id,
                    {
                        "event_id": str(uuid4()),
                        "source_stream": "fraudlens:events",
                        "original_fields": json.dumps(
                            {
                                "event_id": event_id,
                                "tenant_id": "1",
                                "event_type": "transaction.scored",
                                "payload": "{}",
                                "created_at": datetime.now(UTC).isoformat(),
                            }
                        ),
                    },
                )
            ]
        }
    )
    with pytest.raises(DeadLetterReplayError, match="does not match"):
        replay_dead_letter(
            sessions,
            redis,
            source_stream=CONSUMER_DLQ,
            message_id=dead_message_id,
        )
    assert redis.published == []


def test_publisher_dlq_replay_rejects_tampered_created_at():
    sessions = init_database("sqlite:///:memory:")
    outbox_id, tenant_id, event_type, payload, _event_id, _created_at = _outbox_event(sessions)
    dead_message_id = "1800000000004-0"
    redis = FakeRedisReplay(
        {
            PUBLISHER_DLQ: [
                (
                    dead_message_id,
                    {
                        "event_id": outbox_id,
                        "tenant_id": str(tenant_id),
                        "event_type": event_type,
                        "payload": json.dumps(payload, sort_keys=True, separators=(",", ":")),
                        "created_at": datetime.now(UTC).isoformat(),
                    },
                )
            ]
        }
    )
    with pytest.raises(DeadLetterReplayError, match="payload or timestamp"):
        replay_dead_letter(
            sessions,
            redis,
            source_stream=PUBLISHER_DLQ,
            message_id=dead_message_id,
        )
    assert redis.published == []


def test_publisher_replay_requires_matching_dead_outbox_row():
    sessions = init_database("sqlite:///:memory:")
    outbox_id, tenant_id, event_type, payload, _event_id, created_at = _outbox_event(sessions)
    with sessions() as session:
        row = session.get(OutboxEvent, outbox_id)
        row.status = "published"
        session.commit()
    dead_message_id = "1800000000003-0"
    redis = FakeRedisReplay(
        {
            PUBLISHER_DLQ: [
                (
                    dead_message_id,
                    {
                        "event_id": outbox_id,
                        "tenant_id": str(tenant_id),
                        "event_type": event_type,
                        "payload": json.dumps(payload, sort_keys=True, separators=(",", ":")),
                        "created_at": created_at,
                    },
                )
            ]
        }
    )
    with pytest.raises(DeadLetterReplayError, match="no longer marked dead"):
        replay_dead_letter(
            sessions,
            redis,
            source_stream=PUBLISHER_DLQ,
            message_id=dead_message_id,
        )
    assert redis.published == []
