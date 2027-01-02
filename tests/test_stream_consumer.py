from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from fraudlens.broker_resilience import (
    BrokerCircuitBreaker,
    BrokerCircuitOpen,
    BrokerCommandError,
    CircuitBreakingRedis,
)
from fraudlens.storage import ConsumedEventReceipt, init_database
from fraudlens.stream_consumer import (
    ConsumerEventError,
    consume_once,
    process_stream_event,
)


def _message(
    message_id: str = "1700000000000-0",
    *,
    event_id: str = "11111111-1111-4111-8111-111111111111",
    tenant_id: int = 1,
    payload=None,
):
    data = payload or {
        "event_id": 123,
        "transaction_ref": "t1:producer:txn-1",
        "risk_tier": "HIGH",
        "case_id": 7,
        "schema_version": "issuer-v1",
        "provenance_verified": True,
    }
    return message_id, {
        "event_id": event_id,
        "tenant_id": str(tenant_id),
        "event_type": "transaction.scored",
        "payload": json.dumps(data, separators=(",", ":")),
        "created_at": datetime.now(UTC).isoformat(),
    }


class RecordingHandler:
    def __init__(self, fail: bool = False):
        self.fail = fail
        self.calls: list[str] = []

    def handle_event(self, session, event: dict) -> None:
        self.calls.append(event["event_id"])
        if self.fail:
            raise RuntimeError("temporary handler failure")


class FakeRedisConsumer:
    def __init__(self, messages=None, *, deliveries: int = 1):
        self.messages = list(messages or [])
        self.pending_messages = []
        self.deliveries = deliveries
        self.acks: list[str] = []
        self.dead_letters: list[tuple[str, dict]] = []
        self.dead_letter_options: list[dict] = []
        self.groups: set[tuple[str, str]] = set()

    def xgroup_create(self, stream, group, id="0-0", mkstream=True):
        key = (stream, group)
        if key in self.groups:
            raise RuntimeError("BUSYGROUP Consumer Group name already exists")
        self.groups.add(key)

    def xautoclaim(
        self,
        stream,
        group,
        consumer,
        min_idle_time,
        start_id="0-0",
        count=100,
    ):
        messages = self.pending_messages[:count]
        self.pending_messages = self.pending_messages[count:]
        return ("0-0", messages, [])

    def xreadgroup(self, group, consumer, streams, count=100, block=None):
        if not self.messages:
            return []
        messages = self.messages[:count]
        self.messages = self.messages[count:]
        self.pending_messages.extend(messages)
        return [[next(iter(streams)), messages]]

    def xpending_range(self, stream, group, min, max, count=1):
        return [{"times_delivered": self.deliveries}]

    def xack(self, stream, group, message_id):
        self.acks.append(message_id)
        self.pending_messages = [
            item for item in self.pending_messages if item[0] != message_id
        ]
        return 1

    def xadd(self, stream, fields, **kwargs):
        self.dead_letters.append((stream, fields))
        self.dead_letter_options.append(kwargs)
        return f"{len(self.dead_letters)}-0"


def test_consumer_receipt_deduplicates_repeated_delivery():
    sessions = init_database("sqlite:///:memory:")
    handler = RecordingHandler()
    message_id, fields = _message()

    first = process_stream_event(
        sessions,
        consumer_group="fraudlens-workers",
        message_id=message_id,
        fields=fields,
        handler=handler,
    )
    second = process_stream_event(
        sessions,
        consumer_group="fraudlens-workers",
        message_id="1700000000001-0",
        fields=fields,
        handler=handler,
    )

    assert first == "processed"
    assert second == "duplicate"
    stable_event_id = fields["event_id"]
    assert handler.calls == [stable_event_id]
    with sessions() as session:
        receipts = session.scalars(select(ConsumedEventReceipt)).all()
        assert len(receipts) == 1
        assert receipts[0].consumer_group == "fraudlens-workers"
        assert receipts[0].event_id == stable_event_id
        assert receipts[0].payload_hash


def test_workers_in_same_group_share_idempotency_namespace():
    sessions = init_database("sqlite:///:memory:")
    handler = RecordingHandler()
    first_message = _message("1700000000010-0")
    second_message = ("1700000000011-0", first_message[1])
    redis = FakeRedisConsumer([first_message])

    first = consume_once(
        sessions,
        redis,
        handler,
        consumer_name="consumer-process-a",
        group_name="fraudlens-workers",
        block_ms=0,
    )
    redis.messages.append(second_message)
    second = consume_once(
        sessions,
        redis,
        handler,
        consumer_name="consumer-process-b",
        group_name="fraudlens-workers",
        block_ms=0,
    )

    assert first["processed"] == 1
    assert second["duplicates"] == 1
    assert second["processed"] == 0
    assert handler.calls == [first_message[1]["event_id"]]
    assert redis.acks == ["1700000000010-0", "1700000000011-0"]


def test_different_consumer_groups_can_independently_process_the_same_event():
    sessions = init_database("sqlite:///:memory:")
    handler = RecordingHandler()
    message_id, fields = _message()
    first = process_stream_event(
        sessions,
        consumer_group="fraudlens-alerts",
        message_id=message_id,
        fields=fields,
        handler=handler,
    )
    second = process_stream_event(
        sessions,
        consumer_group="fraudlens-audit",
        message_id="1700000000012-0",
        fields=fields,
        handler=handler,
    )

    assert first == "processed"
    assert second == "processed"
    assert handler.calls == [fields["event_id"], fields["event_id"]]


def test_consumer_rejects_event_id_reuse_with_different_payload():
    sessions = init_database("sqlite:///:memory:")
    handler = RecordingHandler()
    message_id, fields = _message()
    process_stream_event(
        sessions,
        consumer_group="fraudlens-workers",
        message_id=message_id,
        fields=fields,
        handler=handler,
    )

    _same_id, tampered = _message(
        "1700000000002-0",
        event_id=fields["event_id"],
        payload={"event_id": 999, "risk_tier": "LOW"},
    )
    with pytest.raises(ConsumerEventError, match="reused with different content"):
        process_stream_event(
            sessions,
            consumer_group="fraudlens-workers",
            message_id=_same_id,
            fields=tampered,
            handler=handler,
        )
    assert handler.calls == [fields["event_id"]]


def test_consumer_acknowledges_only_after_handler_and_receipt_commit():
    sessions = init_database("sqlite:///:memory:")
    message = _message()
    redis = FakeRedisConsumer([message])
    handler = RecordingHandler()

    result = consume_once(
        sessions,
        redis,
        handler,
        consumer_name="consumer-a",
        block_ms=0,
    )

    assert result == {
        "received": 1,
        "processed": 1,
        "duplicates": 0,
        "acknowledged": 1,
        "dead_lettered": 0,
        "failed": 0,
    }
    assert redis.acks == [message[0]]
    assert handler.calls == [message[1]["event_id"]]


def test_failed_handler_stays_pending_then_moves_to_consumer_dlq():
    sessions = init_database("sqlite:///:memory:")
    message = _message()
    redis = FakeRedisConsumer([message], deliveries=1)
    handler = RecordingHandler(fail=True)

    first = consume_once(
        sessions,
        redis,
        handler,
        consumer_name="consumer-a",
        block_ms=0,
        max_delivery_attempts=2,
    )
    assert first["failed"] == 1
    assert first["acknowledged"] == 0
    assert redis.acks == []
    assert redis.dead_letters == []
    with sessions() as session:
        assert session.scalar(select(ConsumedEventReceipt)) is None

    redis.deliveries = 2
    second = consume_once(
        sessions,
        redis,
        handler,
        consumer_name="consumer-b",
        block_ms=0,
        max_delivery_attempts=2,
    )
    assert second["dead_lettered"] == 1
    assert second["acknowledged"] == 1
    assert redis.acks == [message[0]]
    assert redis.dead_letters[0][0] == "fraudlens:events:consumer-dead"
    assert redis.dead_letters[0][1]["error_type"] == "RuntimeError"
    assert redis.dead_letters[0][1]["consumer_group"] == "fraudlens-workers"
    assert redis.dead_letters[0][1]["consumer_name"] == "consumer-b"
    assert redis.dead_letter_options == [{}]


def test_malformed_stream_message_is_dead_lettered_before_ack():
    sessions = init_database("sqlite:///:memory:")
    message_id, fields = _message()
    fields["payload"] = "not-json"
    redis = FakeRedisConsumer([(message_id, fields)])
    handler = RecordingHandler()

    result = consume_once(
        sessions,
        redis,
        handler,
        consumer_name="consumer-a",
        block_ms=0,
    )

    assert result["dead_lettered"] == 1
    assert result["acknowledged"] == 1
    assert redis.acks == [message_id]
    assert redis.dead_letters[0][1]["error_type"] == "ConsumerEventError"
    assert redis.dead_letters[0][1]["stream_entry_id"] == message_id
    assert redis.dead_letters[0][1]["event_id"] == fields["event_id"]
    assert redis.dead_letters[0][1]["consumer_group"] == "fraudlens-workers"
    assert redis.dead_letters[0][1]["consumer_name"] == "consumer-a"
    assert redis.dead_letter_options == [{}]
    assert handler.calls == []


def test_consumer_receipt_prevents_duplicate_signed_webhook_side_effects():
    from fraudlens.webhook_handler import SignedWebhookEventHandler

    sessions = init_database("sqlite:///:memory:")
    message_id, fields = _message()
    sent = []

    class AcceptedResponse:
        status_code = 202

        def close(self):
            return None

    def post(url, **kwargs):
        sent.append((url, kwargs))
        return AcceptedResponse()

    handler = SignedWebhookEventHandler(
        url="https://risk-ops.example/events",
        secret="integration-test-webhook-secret-over-32-bytes",
        request_post=post,
    )

    first = process_stream_event(
        sessions,
        consumer_group="fraudlens-webhook-workers",
        message_id=message_id,
        fields=fields,
        handler=handler,
    )
    second = process_stream_event(
        sessions,
        consumer_group="fraudlens-webhook-workers",
        message_id="1700000000020-0",
        fields=fields,
        handler=handler,
    )

    assert first == "processed"
    assert second == "duplicate"
    assert len(sent) == 1
    assert sent[0][1]["headers"]["Idempotency-Key"] == fields["event_id"]
    assert sent[0][1]["headers"]["X-FraudLens-Event-ID"] == fields["event_id"]


def test_consumer_broker_command_failure_opens_circuit_and_fails_fast():
    sessions = init_database("sqlite:///:memory:")
    raw_redis = FakeRedisConsumer()
    raw_calls = {"read": 0}

    def unavailable_read(*_args, **_kwargs):
        raw_calls["read"] += 1
        raise ConnectionError("private endpoint and credential detail")

    raw_redis.xreadgroup = unavailable_read
    breaker = BrokerCircuitBreaker(failure_threshold=1, reset_timeout_seconds=60)
    redis = CircuitBreakingRedis(raw_redis, breaker=breaker)

    with pytest.raises(BrokerCommandError) as error:
        consume_once(
            sessions,
            redis,
            RecordingHandler(),
            consumer_name="consumer-circuit",
            block_ms=0,
        )
    assert "private endpoint" not in str(error.value)
    assert breaker.is_open is True

    with pytest.raises(BrokerCircuitOpen):
        consume_once(
            sessions,
            redis,
            RecordingHandler(),
            consumer_name="consumer-circuit",
            block_ms=0,
        )
    assert raw_calls["read"] == 1


def test_consumer_group_already_exists_is_not_counted_as_broker_failure():
    raw_redis = FakeRedisConsumer()
    breaker = BrokerCircuitBreaker(failure_threshold=1, reset_timeout_seconds=60)
    redis = CircuitBreakingRedis(raw_redis, breaker=breaker)
    redis.xgroup_create("fraudlens:events", "workers")
    with pytest.raises(RuntimeError, match="BUSYGROUP"):
        redis.xgroup_create("fraudlens:events", "workers")
    assert breaker.is_open is False



def test_consumer_circuit_recovers_after_successful_half_open_read():
    sessions = init_database("sqlite:///:memory:")
    raw_redis = FakeRedisConsumer()
    now = [100.0]
    read_calls = {"count": 0}

    def unavailable_read(*_args, **_kwargs):
        read_calls["count"] += 1
        raise ConnectionError("synthetic broker outage")

    raw_redis.xreadgroup = unavailable_read
    breaker = BrokerCircuitBreaker(
        failure_threshold=1,
        reset_timeout_seconds=5,
        clock=lambda: now[0],
    )
    redis = CircuitBreakingRedis(raw_redis, breaker=breaker)

    with pytest.raises(BrokerCommandError):
        consume_once(
            sessions,
            redis,
            RecordingHandler(),
            consumer_name="consumer-recovery",
            block_ms=0,
        )
    assert breaker.is_open is True

    now[0] += 5

    def recovered_read(*_args, **_kwargs):
        read_calls["count"] += 1
        return []

    raw_redis.xreadgroup = recovered_read
    result = consume_once(
        sessions,
        redis,
        RecordingHandler(),
        consumer_name="consumer-recovery",
        block_ms=0,
    )

    assert result["received"] == 0
    assert result["processed"] == 0
    assert read_calls["count"] == 2
    assert breaker.is_open is False
