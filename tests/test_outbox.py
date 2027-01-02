from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from fraudlens.broker_resilience import BrokerCircuitBreaker, CircuitBreakingRedis
from fraudlens.outbox import dispatch_once
from fraudlens.storage import (
    OutboxEvent,
    create_tenant,
    init_database,
    record_realtime_transaction,
)


class FakeRedisStreams:
    def __init__(self, fail_stream: str | None = None):
        self.fail_stream = fail_stream
        self.records: list[tuple[str, dict]] = []
        self.options: list[dict] = []

    def xadd(self, stream: str, fields: dict, **kwargs):
        self.options.append(kwargs)
        if stream == self.fail_stream:
            raise ConnectionError("synthetic broker failure")
        self.records.append((stream, fields))
        return f"{len(self.records)}-0"


def _score(risk_tier: str = "HIGH") -> dict:
    return {
        "model_name": "outbox-test-model",
        "model_score": 0.97,
        "risk_percentile": 99.0,
        "risk_tier": risk_tier,
        "payload": {"Amount": 64.5},
    }


def _record(session_factory, tenant_id: int, reference: str):
    with session_factory() as session:
        return record_realtime_transaction(
            session,
            transaction_ref=reference,
            scored_row=_score(),
            tenant_id=tenant_id,
            producer_id="a" * 16,
            event_time=datetime.now(UTC).isoformat(),
            schema_version="outbox-test-v1",
        )


def test_scored_event_and_outbox_are_committed_together():
    sessions = init_database("sqlite:///:memory:")
    event, case = _record(sessions, 1, "tenant-1:outbox-atomic")
    assert case is not None
    with sessions() as session:
        rows = session.scalars(select(OutboxEvent)).all()
        assert len(rows) == 1
        assert rows[0].tenant_id == 1
        assert rows[0].event_type == "transaction.scored"
        assert rows[0].payload["event_id"] == event.id
        assert rows[0].payload["case_id"] == case.id
        assert rows[0].status == "pending"


def test_dispatch_publishes_and_marks_outbox_event_as_published():
    sessions = init_database("sqlite:///:memory:")
    _event, _case = _record(sessions, 1, "tenant-1:publish")
    broker = FakeRedisStreams()

    result = dispatch_once(sessions, broker, tenant_id=1)

    assert result == {
        "claimed": 1,
        "published": 1,
        "retried": 0,
        "dead_lettered": 0,
        "errors": 0,
    }
    assert len(broker.records) == 1
    stream, fields = broker.records[0]
    assert stream == "fraudlens:events"
    assert fields["event_id"]
    assert fields["event_type"] == "transaction.scored"
    assert fields["tenant_id"] == "1"
    assert fields["payload"]
    assert broker.options == [{}], "Durable streams must not trim unconsumed messages."
    with sessions() as session:
        row = session.scalar(select(OutboxEvent))
        assert row.status == "published"
        assert row.published_at is not None
        assert row.lease_token is None


def test_failed_publish_is_retried_then_sent_to_dead_letter_stream():
    sessions = init_database("sqlite:///:memory:")
    _record(sessions, 1, "tenant-1:retry")
    broker = FakeRedisStreams(fail_stream="fraudlens:events")

    first = dispatch_once(
        sessions,
        broker,
        tenant_id=1,
        max_attempts=2,
        base_backoff_seconds=0.01,
        max_backoff_seconds=0.1,
    )
    assert first["retried"] == 1
    with sessions() as session:
        row = session.scalar(select(OutboxEvent))
        assert row.status == "pending"
        assert row.attempts == 1
        row.available_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()

    second = dispatch_once(
        sessions,
        broker,
        tenant_id=1,
        max_attempts=2,
        base_backoff_seconds=0.01,
        max_backoff_seconds=0.1,
    )
    assert second["dead_lettered"] == 1
    assert any(stream == "fraudlens:events:dead" for stream, _ in broker.records)
    assert broker.options == [{}, {}, {}], "Primary and dead-letter streams must use operator-controlled retention."
    with sessions() as session:
        row = session.scalar(select(OutboxEvent))
        assert row.status == "dead"
        assert row.attempts == 2
        assert row.last_error == "ConnectionError"


def test_outbox_dispatch_is_scoped_to_the_requested_tenant():
    sessions = init_database("sqlite:///:memory:")
    tenant_two = create_tenant(sessions, slug="outbox-tenant-two", name="Outbox Tenant Two")
    _record(sessions, 1, "tenant-1:event")
    _record(sessions, tenant_two, f"tenant-{tenant_two}:event")
    broker = FakeRedisStreams()

    first = dispatch_once(sessions, broker, tenant_id=1)
    second = dispatch_once(sessions, broker, tenant_id=tenant_two)

    assert first["published"] == 1
    assert second["published"] == 1
    assert {fields["tenant_id"] for _, fields in broker.records} == {"1", str(tenant_two)}


def test_outbox_circuit_breaker_releases_unattempted_leases_without_burning_retries():
    sessions = init_database("sqlite:///:memory:")
    for index in range(5):
        _record(sessions, 1, f"tenant-1:circuit-{index}")
    raw_broker = FakeRedisStreams(fail_stream="fraudlens:events")
    breaker = BrokerCircuitBreaker(failure_threshold=2, reset_timeout_seconds=60)
    broker = CircuitBreakingRedis(raw_broker, breaker=breaker)

    result = dispatch_once(sessions, broker, tenant_id=1)

    assert result["claimed"] == 5
    assert result["published"] == 0
    assert result["retried"] == 2
    assert result["errors"] == 3
    assert len(raw_broker.records) == 0
    assert breaker.is_open is True

    with sessions() as session:
        rows = session.scalars(select(OutboxEvent)).all()
        attempted = [row for row in rows if row.attempts == 1]
        not_attempted = [row for row in rows if row.attempts == 0]
        assert len(attempted) == 2
        assert len(not_attempted) == 3
        assert all(row.status == "pending" for row in rows)
        assert all(row.lease_token is None and row.lease_until is None for row in rows)
        now = datetime.now(UTC)

        def as_utc(value):
            return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)

        assert all(as_utc(row.available_at) > now for row in attempted)
        assert all(as_utc(row.available_at) <= now for row in not_attempted)



def test_outbox_circuit_recovers_after_successful_half_open_publish():
    sessions = init_database("sqlite:///:memory:")
    _record(sessions, 1, "tenant-1:broker-recovery")
    now = [100.0]
    breaker = BrokerCircuitBreaker(
        failure_threshold=1,
        reset_timeout_seconds=5,
        clock=lambda: now[0],
    )
    raw_broker = FakeRedisStreams(fail_stream="fraudlens:events")
    broker = CircuitBreakingRedis(raw_broker, breaker=breaker)

    failed = dispatch_once(
        sessions,
        broker,
        tenant_id=1,
        base_backoff_seconds=0.01,
        max_backoff_seconds=0.1,
    )
    assert failed["retried"] == 1
    assert breaker.is_open is True

    with sessions() as session:
        row = session.scalar(select(OutboxEvent))
        row.available_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()

    now[0] += 5
    raw_broker.fail_stream = None
    recovered = dispatch_once(sessions, broker, tenant_id=1)

    assert recovered["claimed"] == 1
    assert recovered["published"] == 1
    assert recovered["retried"] == 0
    assert recovered["errors"] == 0
    assert breaker.is_open is False
    assert [stream for stream, _fields in raw_broker.records] == ["fraudlens:events"]
    with sessions() as session:
        row = session.scalar(select(OutboxEvent))
        assert row.status == "published"
        assert row.attempts == 2
        assert row.lease_token is None
