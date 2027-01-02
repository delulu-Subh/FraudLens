from __future__ import annotations

import pytest

from fraudlens.broker_resilience import (
    BrokerCircuitBreaker,
    BrokerCircuitOpen,
    BrokerCommandError,
    CircuitBreakingRedis,
)


class FakeBroker:
    def __init__(self):
        self.fail = True
        self.calls = 0

    def xadd(self, *_args, **_kwargs):
        self.calls += 1
        if self.fail:
            raise ConnectionError("secret endpoint token=do-not-leak")
        return "1-0"

    def xgroup_create(self, *_args, **_kwargs):
        raise RuntimeError("BUSYGROUP Consumer Group name already exists")


def test_circuit_opens_after_threshold_and_successful_probe_closes_it():
    now = [100.0]
    breaker = BrokerCircuitBreaker(
        failure_threshold=2,
        reset_timeout_seconds=10,
        clock=lambda: now[0],
    )
    raw = FakeBroker()
    redis = CircuitBreakingRedis(raw, breaker=breaker)

    for _ in range(2):
        with pytest.raises(BrokerCommandError):
            redis.xadd("events", {})
    assert breaker.is_open is True
    with pytest.raises(BrokerCircuitOpen, match="circuit is open"):
        redis.xadd("events", {})
    assert raw.calls == 2

    now[0] += 10
    raw.fail = False
    assert redis.xadd("events", {}) == "1-0"
    assert breaker.is_open is False
    assert raw.calls == 3


def test_circuit_allows_only_one_half_open_probe():
    now = [0.0]
    breaker = BrokerCircuitBreaker(
        failure_threshold=1,
        reset_timeout_seconds=5,
        clock=lambda: now[0],
    )
    breaker.record_failure()
    now[0] += 5
    breaker.before_call()
    with pytest.raises(BrokerCircuitOpen, match="probe is in progress"):
        breaker.before_call()
    breaker.record_success()
    breaker.before_call()


def test_failed_half_open_probe_reopens_circuit():
    now = [5.0]
    breaker = BrokerCircuitBreaker(
        failure_threshold=5,
        reset_timeout_seconds=5,
        clock=lambda: now[0],
    )
    breaker.record_failure()
    now[0] += 5
    breaker.before_call()
    breaker.record_failure()
    assert breaker.is_open is True
    with pytest.raises(BrokerCircuitOpen):
        breaker.before_call()


def test_busygrouperror_is_not_counted_as_broker_outage():
    breaker = BrokerCircuitBreaker(failure_threshold=1, reset_timeout_seconds=30)
    redis = CircuitBreakingRedis(FakeBroker(), breaker=breaker)
    with pytest.raises(RuntimeError, match="BUSYGROUP"):
        redis.xgroup_create("events", "workers")
    assert breaker.is_open is False


@pytest.mark.parametrize(
    "threshold, timeout",
    [(0, 5), (21, 5), (True, 5), (2, 0), (2, 301), (2, float("inf"))],
)
def test_invalid_circuit_configuration_is_rejected(threshold, timeout):
    with pytest.raises(RuntimeError, match="circuit-breaker"):
        BrokerCircuitBreaker(
            failure_threshold=threshold,
            reset_timeout_seconds=timeout,
        )


def test_redis_command_errors_do_not_expose_connector_exception_text():
    raw = FakeBroker()
    breaker = BrokerCircuitBreaker(failure_threshold=1, reset_timeout_seconds=30)
    redis = CircuitBreakingRedis(raw, breaker=breaker)
    with pytest.raises(BrokerCommandError) as error:
        redis.xadd("events", {})
    assert "secret endpoint" not in str(error.value)
    assert "do-not-leak" not in str(error.value)


def test_command_failures_are_not_reset_by_success_of_a_different_command():
    breaker = BrokerCircuitBreaker(failure_threshold=2, reset_timeout_seconds=30)

    class PartialOutageBroker:
        def __init__(self):
            self.read_calls = 0

        def xreadgroup(self, *_args, **_kwargs):
            self.read_calls += 1
            raise ConnectionError("read path unavailable")

        def xgroup_create(self, *_args, **_kwargs):
            return True

    raw = PartialOutageBroker()
    redis = CircuitBreakingRedis(raw, breaker=breaker)

    for _ in range(2):
        with pytest.raises(BrokerCommandError):
            redis.xreadgroup("workers", "consumer", {"events": ">"})
        assert redis.xgroup_create("events", "workers") is True

    with pytest.raises(BrokerCircuitOpen, match="xreadgroup"):
        redis.xreadgroup("workers", "consumer", {"events": ">"})
    assert raw.read_calls == 2
    assert breaker.is_open is True
    assert breaker.is_open_for("xgroup_create") is False
