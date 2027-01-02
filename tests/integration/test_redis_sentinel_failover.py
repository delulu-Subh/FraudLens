from __future__ import annotations

import os
import time
import uuid

import pytest

MASTER_NAME = "fraudlens-master"
REDIS_PORT = 6379


def _wait_until(predicate, *, timeout: float, description: str):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
        except Exception as exc:
            last_error = type(exc).__name__
        else:
            if value:
                return value
        time.sleep(0.2)
    detail = f"; last_error={last_error}" if last_error else ""
    pytest.fail(f"{description} did not become ready within {timeout:.1f}s{detail}")


@pytest.fixture()
def sentinel_manager():
    sentinel_urls = os.getenv("FRAUDLENS_TEST_REDIS_SENTINEL_URLS") or os.getenv(
        "FRAUDLENS_TEST_REDIS_SENTINEL_URL"
    )
    if not sentinel_urls:
        pytest.skip(
            "FRAUDLENS_TEST_REDIS_SENTINEL_URLS or FRAUDLENS_TEST_REDIS_SENTINEL_URL "
            "is required for Sentinel integration tests"
        )

    import urllib.parse

    from redis.sentinel import Sentinel

    sentinel_addresses = []
    for sentinel_url in sentinel_urls.split(","):
        parsed = urllib.parse.urlsplit(sentinel_url.strip())
        if parsed.scheme != "redis" or not parsed.hostname:
            pytest.fail("Sentinel URLs must be redis://host:port URLs.")
        sentinel_addresses.append((parsed.hostname, parsed.port or 26379))
    if not sentinel_addresses or len(set(sentinel_addresses)) != len(sentinel_addresses):
        pytest.fail("At least one unique Sentinel address is required.")

    primary_host = os.getenv("FRAUDLENS_TEST_REDIS_PRIMARY_HOST", "redis-primary")
    sentinel = Sentinel(
        sentinel_addresses,
        socket_connect_timeout=2,
        socket_timeout=2,
        sentinel_kwargs={"socket_connect_timeout": 2, "socket_timeout": 2},
    )
    _wait_until(
        lambda: sentinel.discover_master(MASTER_NAME) == (primary_host, REDIS_PORT),
        timeout=25,
        description="Redis Sentinel discovery of the initial primary",
    )
    yield sentinel


def test_real_redis_sentinel_promotes_replica_and_application_breaker_recovers(
    sentinel_manager,
):
    import redis

    from fraudlens.broker_resilience import (
        BrokerCircuitBreaker,
        BrokerCircuitOpen,
        BrokerCommandError,
        CircuitBreakingRedis,
    )

    primary_host = os.getenv("FRAUDLENS_TEST_REDIS_PRIMARY_HOST", "redis-primary")
    replica_host = os.getenv("FRAUDLENS_TEST_REDIS_REPLICA_HOST", "redis-replica")
    primary = redis.Redis(
        host=primary_host,
        port=REDIS_PORT,
        decode_responses=True,
        socket_connect_timeout=1,
        socket_timeout=1,
    )
    replica = redis.Redis(
        host=replica_host,
        port=REDIS_PORT,
        decode_responses=True,
        socket_connect_timeout=1,
        socket_timeout=1,
    )
    from fraudlens.broker_client import create_broker_client
    from fraudlens.config import Settings

    managed_master = create_broker_client(
        Settings(
            broker_sentinel_urls=tuple(
                item.strip()
                for item in os.environ["FRAUDLENS_TEST_REDIS_SENTINEL_URLS"].split(",")
                if item.strip()
            ),
            broker_sentinel_master_name=MASTER_NAME,
            # The Sentinel discovery result replaces this seed address on connect.
            broker_sentinel_data_url="redis://unused-data-seed:6379/0",
            broker_sentinel_min_other_sentinels=1,
        )
    )

    marker_key = f"fraudlens:sentinel:marker:{uuid.uuid4().hex}"
    stream = f"fraudlens:sentinel:events:{uuid.uuid4().hex}"
    marker_value = uuid.uuid4().hex
    now = [100.0]
    breaker = BrokerCircuitBreaker(
        failure_threshold=1,
        reset_timeout_seconds=1,
        clock=lambda: now[0],
    )
    # The direct client proves the old primary is unavailable. The Sentinel-aware
    # client shares the same breaker and proves recovery after promotion.
    guarded_primary = CircuitBreakingRedis(primary, breaker=breaker)
    guarded_master = CircuitBreakingRedis(managed_master, breaker=breaker)

    try:
        assert primary.ping() is True
        assert replica.ping() is True
        _wait_until(
            lambda: replica.info("replication").get("master_link_status") == "up",
            timeout=20,
            description="Redis replica synchronization",
        )
        _wait_until(
            lambda: sentinel_manager.discover_slaves(MASTER_NAME),
            timeout=20,
            description="Sentinel discovery of the replica candidate",
        )

        primary.set(marker_key, marker_value)
        _wait_until(
            lambda: replica.get(marker_key) == marker_value,
            timeout=10,
            description="Replication of the pre-failover marker",
        )

        before_id = guarded_master.xadd(stream, {"phase": "before-failover"})
        _wait_until(
            lambda: bool(replica.xrange(stream, min=before_id, max=before_id)),
            timeout=10,
            description="Replication of the pre-failover stream entry",
        )

        # SHUTDOWN closes the actual primary process. The Sentinel-managed client
        # deliberately retains an established connection so its next write observes
        # the leader loss and exercises FraudLens's real broker circuit breaker.
        try:
            primary.execute_command("SHUTDOWN", "NOSAVE")
        except redis.exceptions.RedisError:
            pass
        else:
            pytest.fail("Redis primary accepted SHUTDOWN without closing the connection")

        _wait_until(
            lambda: _primary_is_unavailable(primary, redis),
            timeout=5,
            description="Shutdown of the original Redis primary",
        )

        with pytest.raises(BrokerCommandError, match="Redis command xadd failed"):
            guarded_primary.xadd(stream, {"phase": "during-primary-loss"})
        assert breaker.is_open_for("xadd") is True

        with pytest.raises(BrokerCircuitOpen):
            guarded_master.xadd(stream, {"phase": "blocked-by-open-breaker"})

        # Sentinel must report the replica as the new writable primary before the
        # half-open application probe is allowed to run.
        def promoted_address():
            # Sentinel may temporarily return no address during leader election.
            # Compare the advertised IP, not a Docker DNS alias that disappears
            # when the old primary container exits.
            return sentinel_manager.discover_master(MASTER_NAME) == (
                replica_host,
                REDIS_PORT,
            )

        _wait_until(
            promoted_address,
            timeout=60,
            description="Sentinel promotion of the replica",
        )

        def recovery_write():
            # Advance only the injected breaker clock; Sentinel's real promotion
            # and connection establishment continue to use wall-clock time.
            if breaker.is_open_for("xadd"):
                now[0] += 1.1
            try:
                return guarded_master.xadd(stream, {"phase": "after-promotion"})
            except (BrokerCommandError, BrokerCircuitOpen):
                now[0] += 1.1
                return None

        after_id = _wait_until(
            recovery_write,
            timeout=20,
            description="Half-open Redis write through the promoted primary",
        )
        assert after_id
        assert breaker.is_open_for("xadd") is False

        promoted_master = sentinel_manager.master_for(
            MASTER_NAME,
            decode_responses=True,
            socket_connect_timeout=1,
            socket_timeout=1,
        )
        assert promoted_master.get(marker_key) == marker_value
        entries = promoted_master.xrange(stream)
        assert [entry[1]["phase"] for entry in entries] == [
            "before-failover",
            "after-promotion",
        ]
        promoted_master.close()
    finally:
        for client in (managed_master, primary, replica):
            try:
                client.close()
            except Exception:
                pass
        try:
            current_master = sentinel_manager.master_for(
                MASTER_NAME,
                decode_responses=True,
                socket_connect_timeout=1,
                socket_timeout=1,
            )
            current_master.delete(marker_key, stream)
            current_master.close()
        except redis.exceptions.RedisError:
            pass


def _primary_is_unavailable(primary, redis_module) -> bool:
    try:
        return primary.ping() is False
    except redis_module.exceptions.RedisError:
        return True
