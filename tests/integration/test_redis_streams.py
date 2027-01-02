from __future__ import annotations

import json
import multiprocessing
import os
import time
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import select, text

from fraudlens.broker_resilience import (
    BrokerCircuitBreaker,
    BrokerCircuitOpen,
    BrokerCommandError,
    CircuitBreakingRedis,
)
from fraudlens.outbox import dispatch_once
from fraudlens.storage import (
    ConsumedEventReceipt,
    OutboxEvent,
    init_database,
    record_realtime_transaction,
)
from fraudlens.stream_consumer import consume_once


@pytest.fixture
def redis_client():
    url = os.getenv("FRAUDLENS_TEST_REDIS_URL")
    if not url:
        pytest.skip("FRAUDLENS_TEST_REDIS_URL is required for real Redis integration tests")

    import redis

    client = redis.Redis.from_url(
        url,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=3,
        health_check_interval=10,
    )
    try:
        client.ping()
    except redis.RedisError:
        client.close()
        pytest.skip("Configured Redis integration service is unavailable")
    yield client
    client.close()


def _unique_stream(prefix: str) -> str:
    return f"fraudlens:ci:{prefix}:{uuid.uuid4().hex}"


def test_real_redis_consumer_group_reclaims_pending_entries(redis_client):
    stream = _unique_stream("claim")
    group = f"ci-{uuid.uuid4().hex[:20]}"
    try:
        redis_client.xgroup_create(stream, group, id="0-0", mkstream=True)
        entry_id = redis_client.xadd(stream, {"event_id": "pending-test"})
        first_read = redis_client.xreadgroup(
            group,
            "consumer-a",
            {stream: ">"},
            count=1,
            block=0,
        )
        assert first_read[0][1][0][0] == entry_id

        pending = redis_client.xpending_range(
            stream,
            group,
            min=entry_id,
            max=entry_id,
            count=1,
        )
        assert len(pending) == 1
        assert pending[0]["consumer"] == "consumer-a"

        claimed = redis_client.xautoclaim(
            stream,
            group,
            "consumer-b",
            min_idle_time=0,
            start_id="0-0",
            count=1,
        )
        assert claimed[1][0][0] == entry_id
        transferred = redis_client.xpending_range(
            stream,
            group,
            min=entry_id,
            max=entry_id,
            count=1,
        )
        assert transferred[0]["consumer"] == "consumer-b"
        assert redis_client.xack(stream, group, entry_id) == 1
        assert redis_client.xpending_range(
            stream,
            group,
            min=entry_id,
            max=entry_id,
            count=1,
        ) == []
    finally:
        redis_client.delete(stream)


def test_real_redis_recovers_after_a_live_client_socket_is_disconnected(redis_client):
    import redis

    stream = _unique_stream("recovery")
    now = [100.0]
    breaker = BrokerCircuitBreaker(
        failure_threshold=1,
        reset_timeout_seconds=5,
        clock=lambda: now[0],
    )

    class DisconnectOnce:
        def __init__(self, client):
            self.client = client
            self.disconnected = False

        def xadd(self, *args, **kwargs):
            if not self.disconnected:
                self.disconnected = True
                # Force redis-py's established TCP connections to close. The
                # next command must create a fresh connection to the live server.
                self.client.connection_pool.disconnect(inuse_connections=True)
                raise redis.exceptions.ConnectionError("synthetic connection reset")
            return self.client.xadd(*args, **kwargs)

    guarded = CircuitBreakingRedis(DisconnectOnce(redis_client), breaker=breaker)
    try:
        with pytest.raises(BrokerCommandError, match="ConnectionError"):
            guarded.xadd(stream, {"event_id": "recovery-test"})
        assert breaker.is_open_for("xadd") is True

        with pytest.raises(BrokerCircuitOpen):
            guarded.xadd(stream, {"event_id": "blocked-during-open"})

        now[0] += 5
        entry_id = guarded.xadd(stream, {"event_id": "recovered"})
        assert entry_id
        assert breaker.is_open_for("xadd") is False
        records = redis_client.xrange(stream, min=entry_id, max=entry_id)
        assert len(records) == 1
        assert records[0][1]["event_id"] == "recovered"
    finally:
        redis_client.delete(stream)


class RecordingHandler:
    def __init__(self):
        self.event_ids = []

    def handle_event(self, session, event):
        self.event_ids.append(event["event_id"])


def test_real_redis_outbox_consumer_roundtrip_is_idempotent(redis_client):
    sessions = init_database("sqlite:///:memory:")
    stream = _unique_stream("events")
    dead_letter = f"{stream}:dead"
    group = f"ci-{uuid.uuid4().hex[:20]}"
    handler = RecordingHandler()

    with sessions() as session:
        record_realtime_transaction(
            session,
            transaction_ref=f"tenant-1:redis-{uuid.uuid4().hex}",
            scored_row={
                "model_name": "redis-integration-test",
                "model_score": 0.97,
                "risk_percentile": 99.0,
                "risk_tier": "HIGH",
                "payload": {"Amount": 42.5},
            },
            tenant_id=1,
            producer_id="a" * 16,
            event_time=datetime.now(UTC).isoformat(),
            schema_version="redis-ci-v1",
        )

    publisher = CircuitBreakingRedis(
        redis_client,
        breaker=BrokerCircuitBreaker(failure_threshold=2, reset_timeout_seconds=5),
    )
    consumer = CircuitBreakingRedis(
        redis_client,
        breaker=BrokerCircuitBreaker(failure_threshold=2, reset_timeout_seconds=5),
    )
    try:
        published = dispatch_once(
            sessions,
            publisher,
            tenant_id=1,
            stream_name=stream,
            dead_letter_stream=dead_letter,
        )
        assert published["published"] == 1
        assert published["errors"] == 0

        first = consume_once(
            sessions,
            consumer,
            handler,
            consumer_name="consumer-a",
            group_name=group,
            stream_name=stream,
            dead_letter_stream=dead_letter,
            block_ms=0,
            claim_idle_ms=1000,
        )
        assert first["processed"] == 1
        assert first["acknowledged"] == 1

        original = redis_client.xrange(stream)
        assert len(original) == 1
        duplicate_entry_id = redis_client.xadd(stream, original[0][1])

        second = consume_once(
            sessions,
            consumer,
            handler,
            consumer_name="consumer-b",
            group_name=group,
            stream_name=stream,
            dead_letter_stream=dead_letter,
            block_ms=0,
            claim_idle_ms=1000,
        )
        assert second["duplicates"] == 1
        assert second["acknowledged"] == 1
        assert handler.event_ids == [original[0][1]["event_id"]]

        with sessions() as session:
            outbox = session.scalar(select(OutboxEvent))
            receipts = session.scalars(select(ConsumedEventReceipt)).all()
            assert outbox.status == "published"
            assert len(receipts) == 1
            assert receipts[0].event_id == original[0][1]["event_id"]
        assert duplicate_entry_id != original[0][0]
    finally:
        redis_client.delete(stream, dead_letter)

class _CrashBeforeAckRedis:
    """Delegate real Redis commands but terminate the worker at the ACK boundary."""

    def __init__(self, client):
        self._client = client

    def __getattr__(self, name):
        if name == "xack":
            return self._crash_before_ack
        return getattr(self._client, name)

    @staticmethod
    def _crash_before_ack(*_args, **_kwargs):
        # The consumer has already returned from process_stream_event, whose DB
        # transaction includes both the idempotency receipt and handler effect.
        os._exit(73)


class _DurableSideEffectHandler:
    def handle_event(self, session, event):
        session.execute(
            text(
                "INSERT INTO ci_consumer_crash_effects (event_id) VALUES (:event_id)"
            ),
            {"event_id": event["event_id"]},
        )


def _crash_consumer_after_commit(
    database_url: str,
    redis_url: str,
    stream_name: str,
    group_name: str,
) -> None:
    import redis

    from fraudlens.storage import init_database
    from fraudlens.stream_consumer import consume_once

    sessions = init_database(database_url)
    client = redis.Redis.from_url(
        redis_url,
        decode_responses=True,
        socket_connect_timeout=3,
        socket_timeout=3,
    )
    consume_once(
        sessions,
        _CrashBeforeAckRedis(client),
        _DurableSideEffectHandler(),
        consumer_name="crashed-consumer",
        group_name=group_name,
        stream_name=stream_name,
        dead_letter_stream=f"{stream_name}:dead",
        block_ms=0,
        claim_idle_ms=1000,
    )
    # A normal return means the intended crash boundary was not reached.
    os._exit(74)


def test_real_redis_recovers_after_consumer_process_crashes_after_commit_before_ack(
    redis_client,
    tmp_path,
):
    database_path = tmp_path / "consumer-crash.sqlite"
    database_url = f"sqlite:///{database_path.as_posix()}"
    sessions = init_database(database_url)
    engine = sessions.kw["bind"]
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE ci_consumer_crash_effects "
                "(event_id VARCHAR(36) PRIMARY KEY)"
            )
        )

    stream = _unique_stream("consumer-crash")
    dead_letter = f"{stream}:dead"
    group = f"ci-{uuid.uuid4().hex[:20]}"
    event_id = str(uuid.uuid4())
    fields = {
        "event_id": event_id,
        "tenant_id": "1",
        "event_type": "transaction.scored",
        "payload": json.dumps({"transaction_ref": "crash-window-test", "risk_tier": "HIGH"}),
        "created_at": datetime.now(UTC).isoformat(),
    }

    try:
        entry_id = redis_client.xadd(stream, fields)
        context = multiprocessing.get_context("spawn")
        worker = context.Process(
            target=_crash_consumer_after_commit,
            args=(database_url, os.environ["FRAUDLENS_TEST_REDIS_URL"], stream, group),
        )
        worker.start()
        worker.join(timeout=25)
        if worker.is_alive():
            worker.terminate()
            worker.join(timeout=5)
            pytest.fail("Consumer process did not reach the deliberate pre-ACK crash boundary.")
        assert worker.exitcode == 73

        pending = redis_client.xpending_range(
            stream,
            group,
            min=entry_id,
            max=entry_id,
            count=1,
        )
        assert len(pending) == 1
        assert pending[0]["consumer"] == "crashed-consumer"
        assert redis_client.xpending(stream, group)["pending"] == 1

        with sessions() as session:
            receipt = session.scalar(
                select(ConsumedEventReceipt).where(
                    ConsumedEventReceipt.tenant_id == 1,
                    ConsumedEventReceipt.consumer_group == group,
                    ConsumedEventReceipt.event_id == event_id,
                )
            )
            side_effect_count = session.execute(
                text("SELECT COUNT(*) FROM ci_consumer_crash_effects")
            ).scalar_one()
            assert receipt is not None
            assert side_effect_count == 1

        # XAUTOCLAIM requires the pending delivery to be idle for at least 1s.
        time.sleep(1.1)
        recovered = consume_once(
            sessions,
            redis_client,
            _DurableSideEffectHandler(),
            consumer_name="recovery-consumer",
            group_name=group,
            stream_name=stream,
            dead_letter_stream=dead_letter,
            block_ms=0,
            claim_idle_ms=1000,
        )
        assert recovered["received"] == 1
        assert recovered["processed"] == 0
        assert recovered["duplicates"] == 1
        assert recovered["acknowledged"] == 1
        assert recovered["failed"] == 0
        assert redis_client.xpending(stream, group)["pending"] == 0

        with sessions() as session:
            receipts = session.scalars(
                select(ConsumedEventReceipt).where(
                    ConsumedEventReceipt.tenant_id == 1,
                    ConsumedEventReceipt.consumer_group == group,
                    ConsumedEventReceipt.event_id == event_id,
                )
            ).all()
            side_effect_count = session.execute(
                text("SELECT COUNT(*) FROM ci_consumer_crash_effects")
            ).scalar_one()
            assert len(receipts) == 1
            assert side_effect_count == 1
    finally:
        redis_client.delete(stream, dead_letter)
        engine.dispose()

def _crash_publisher_after_xadd(
    database_url: str,
    redis_url: str,
    stream_name: str,
    dead_letter_stream: str,
) -> None:
    import redis

    from fraudlens.outbox import dispatch_once
    from fraudlens.storage import init_database

    class _CrashAfterXaddRedis:
        def __init__(self, client):
            self._client = client

        def __getattr__(self, name):
            if name == "xadd":
                return self._xadd_then_crash
            return getattr(self._client, name)

        def _xadd_then_crash(self, *args, **kwargs):
            self._client.xadd(*args, **kwargs)
            # The outbox claim/lease has committed, and Redis has the event,
            # but dispatch_once has not committed status="published".
            os._exit(75)

    sessions = init_database(database_url)
    client = redis.Redis.from_url(
        redis_url,
        decode_responses=True,
        socket_connect_timeout=3,
        socket_timeout=3,
    )
    dispatch_once(
        sessions,
        _CrashAfterXaddRedis(client),
        tenant_id=1,
        lease_seconds=1,
        stream_name=stream_name,
        dead_letter_stream=dead_letter_stream,
    )
    os._exit(76)


def test_real_redis_publisher_process_crash_after_xadd_republishes_stable_event_id_once_consumed(
    redis_client,
    tmp_path,
):
    database_path = tmp_path / "publisher-crash.sqlite"
    database_url = f"sqlite:///{database_path.as_posix()}"
    sessions = init_database(database_url)
    engine = sessions.kw["bind"]
    transaction_ref = f"tenant-1:publisher-crash-{uuid.uuid4().hex}"

    with sessions() as session:
        record_realtime_transaction(
            session,
            transaction_ref=transaction_ref,
            scored_row={
                "model_name": "publisher-crash-integration-test",
                "model_score": 0.98,
                "risk_percentile": 99.5,
                "risk_tier": "HIGH",
                "payload": {"Amount": 75.0},
            },
            tenant_id=1,
            producer_id="b" * 16,
            event_time=datetime.now(UTC).isoformat(),
            schema_version="publisher-crash-v1",
        )
        outbox = session.scalar(select(OutboxEvent))
        assert outbox is not None
        event_id = outbox.id

    stream = _unique_stream("publisher-crash")
    dead_letter = f"{stream}:dead"
    group = f"ci-{uuid.uuid4().hex[:20]}"
    try:
        context = multiprocessing.get_context("spawn")
        worker = context.Process(
            target=_crash_publisher_after_xadd,
            args=(
                database_url,
                os.environ["FRAUDLENS_TEST_REDIS_URL"],
                stream,
                dead_letter,
            ),
        )
        worker.start()
        worker.join(timeout=25)
        if worker.is_alive():
            worker.terminate()
            worker.join(timeout=5)
            pytest.fail("Publisher process did not reach the deliberate post-XADD crash boundary.")
        assert worker.exitcode == 75

        first_delivery = redis_client.xrange(stream)
        assert len(first_delivery) == 1
        assert first_delivery[0][1]["event_id"] == event_id
        with sessions() as session:
            outbox = session.get(OutboxEvent, event_id)
            assert outbox is not None
            assert outbox.status == "processing"
            assert outbox.attempts == 1
            assert outbox.lease_until is not None

        # The first worker died with a committed lease. Wait for that lease to
        # expire, then verify the normal dispatcher can reclaim and republish.
        time.sleep(1.1)
        recovered = dispatch_once(
            sessions,
            redis_client,
            tenant_id=1,
            lease_seconds=1,
            stream_name=stream,
            dead_letter_stream=dead_letter,
        )
        assert recovered["claimed"] == 1
        assert recovered["published"] == 1
        assert recovered["errors"] == 0

        deliveries = redis_client.xrange(stream)
        assert len(deliveries) == 2
        assert deliveries[0][0] != deliveries[1][0]
        assert [entry[1]["event_id"] for entry in deliveries] == [event_id, event_id]

        handler = RecordingHandler()
        consumed = consume_once(
            sessions,
            redis_client,
            handler,
            consumer_name="publisher-recovery-consumer",
            group_name=group,
            stream_name=stream,
            dead_letter_stream=dead_letter,
            block_ms=0,
            claim_idle_ms=1000,
        )
        assert consumed["received"] == 2
        assert consumed["processed"] == 1
        assert consumed["duplicates"] == 1
        assert consumed["acknowledged"] == 2
        assert handler.event_ids == [event_id]
        assert redis_client.xpending(stream, group)["pending"] == 0

        with sessions() as session:
            outbox = session.get(OutboxEvent, event_id)
            receipts = session.scalars(
                select(ConsumedEventReceipt).where(
                    ConsumedEventReceipt.tenant_id == 1,
                    ConsumedEventReceipt.consumer_group == group,
                    ConsumedEventReceipt.event_id == event_id,
                )
            ).all()
            assert outbox is not None
            assert outbox.status == "published"
            assert outbox.attempts == 2
            assert len(receipts) == 1
    finally:
        redis_client.delete(stream, dead_letter)
        engine.dispose()

