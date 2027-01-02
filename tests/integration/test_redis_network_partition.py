from __future__ import annotations

import ipaddress
import os
import subprocess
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
        time.sleep(0.25)
    detail = f"; last_error={last_error}" if last_error else ""
    pytest.fail(f"{description} did not become ready within {timeout:.1f}s{detail}")


def _docker_iptables(container: str, action: str, chain: str, direction: str, peer_ip: str):
    subprocess.run(
        [
            "docker", "exec", container, "iptables", action, chain,
            direction, peer_ip, "-j", "DROP",
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )


def _remove_partition(container: str, rules: list[tuple[str, str, str]]) -> None:
    for action, chain, peer_ip in reversed(rules):
        subprocess.run(
            [
                "docker", "exec", container, "iptables", "-D", chain,
                action, peer_ip, "-j", "DROP",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )


def test_live_primary_network_partition_fences_stale_writes_and_recovers_sentinel_client():
    sentinel_urls = os.getenv("FRAUDLENS_TEST_REDIS_SENTINEL_URLS")
    primary_url = os.getenv("FRAUDLENS_TEST_REDIS_PRIMARY_URL")
    primary_host = os.getenv("FRAUDLENS_TEST_REDIS_PRIMARY_HOST")
    replica_host = os.getenv("FRAUDLENS_TEST_REDIS_REPLICA_HOST")
    peer_value = os.getenv("FRAUDLENS_TEST_REDIS_PARTITION_PEERS")
    if not all((sentinel_urls, primary_url, primary_host, replica_host, peer_value)):
        pytest.skip("Dedicated Redis Sentinel network-partition CI topology is required.")

    import redis

    from fraudlens.broker_client import create_broker_client
    from fraudlens.config import Settings

    peers = sorted({str(ipaddress.ip_address(item.strip())) for item in peer_value.split(",")})
    expected_peers = {str(ipaddress.ip_address(replica_host))}
    parsed_sentinel_urls = []
    for value in sentinel_urls.split(","):
        raw_url = value.strip()
        if not raw_url.startswith("redis://"):
            pytest.fail("Partition test Sentinel endpoints must be absolute redis://host:port URLs.")
        authority, separator, database = raw_url.removeprefix("redis://").partition("/")
        hostname, colon, raw_port = authority.rpartition(":")
        if not separator or database != "0" or not colon or not hostname:
            pytest.fail("Partition test Sentinel endpoints must use a host, port and database 0.")
        try:
            port = int(raw_port)
        except ValueError:
            pytest.fail("Partition test Sentinel endpoint port must be numeric.")
        if not 1 <= port <= 65535:
            pytest.fail("Partition test Sentinel endpoint port is out of range.")
        parsed_sentinel_urls.append((hostname, port))
        if hostname != "127.0.0.1":
            pytest.fail("Partition test Sentinel endpoints must use the host-published loopback ports.")
    if len(parsed_sentinel_urls) != 3 or len(set(parsed_sentinel_urls)) != 3:
        pytest.fail("Partition test requires three unique published Sentinel endpoints.")
    if len(peers) != 4 or not expected_peers.issubset(set(peers)):
        pytest.fail("Partition test requires the replica and all three Sentinel peer IPs.")

    container = os.getenv(
        "FRAUDLENS_TEST_REDIS_PRIMARY_CONTAINER",
        "fraudlens-redis-partition-primary",
    )
    if container != "fraudlens-redis-partition-primary":
        pytest.fail("Unexpected primary container name for network-partition test.")

    primary = redis.Redis.from_url(
        primary_url,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=2,
    )
    settings = Settings(
        broker_sentinel_urls=tuple(
            f"redis://{host}:{port}/0" for host, port in parsed_sentinel_urls
        ),
        broker_sentinel_master_name=MASTER_NAME,
        broker_sentinel_data_url="redis://unused-data-seed:6379/0",
        broker_sentinel_min_other_sentinels=1,
    )
    managed = create_broker_client(settings)
    marker_key = f"fraudlens:partition:marker:{uuid.uuid4().hex}"
    stale_key = f"fraudlens:partition:stale:{uuid.uuid4().hex}"
    promoted_key = f"fraudlens:partition:promoted:{uuid.uuid4().hex}"
    stream = f"fraudlens:partition:events:{uuid.uuid4().hex}"
    value = uuid.uuid4().hex
    installed_rules: list[tuple[str, str, str]] = []
    replica = None

    try:
        assert primary.ping() is True
        assert managed.ping() is True
        assert managed.sentinel_manager.discover_master(MASTER_NAME) == (
            primary_host,
            REDIS_PORT,
        )

        # Warm the Sentinel-managed pool so the test exercises a cached connection
        # to the old primary, not merely a new connection created after failover.
        before_id = managed.xadd(stream, {"phase": "before-partition"})
        assert before_id
        primary.set(marker_key, value)

        replica = redis.Redis(
            host=replica_host,
            port=REDIS_PORT,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
        _wait_until(
            lambda: replica.get(marker_key) == value,
            timeout=15,
            description="Replication of the pre-partition marker",
        )

        # Drop only Redis data/replication and Sentinel control-plane peer traffic.
        # The runner's published client connection remains reachable, so the old
        # primary stays alive and can demonstrate write fencing rather than shutdown.
        for peer_ip in peers:
            _docker_iptables(container, "-I", "INPUT", "-s", peer_ip)
            installed_rules.append(("-s", "INPUT", peer_ip))
            _docker_iptables(container, "-I", "OUTPUT", "-d", peer_ip)
            installed_rules.append(("-d", "OUTPUT", peer_ip))

        assert primary.ping() is True, "Old primary must remain alive during the partition."
        _wait_until(
            lambda: int(primary.info("replication").get("min_slaves_good_slaves", 1)) == 0,
            timeout=15,
            description="Old primary replica-fencing threshold",
        )
        with pytest.raises(redis.exceptions.ResponseError, match="NOREPLICAS"):
            primary.set(stale_key, "must-not-be-accepted")

        # Sentinels should promote the isolated replica while the old primary
        # remains alive and fenced from accepting writes without a good replica.
        def promoted_address():
            address = managed.sentinel_manager.discover_master(MASTER_NAME)
            return address if address == (replica_host, REDIS_PORT) else None

        promoted_address = _wait_until(
            promoted_address,
            timeout=60,
            description="Sentinel promotion during a live-primary network partition",
        )
        assert promoted_address == (replica_host, REDIS_PORT)
        assert primary.ping() is True
        with pytest.raises(redis.exceptions.ResponseError, match="NOREPLICAS"):
            primary.set(stale_key, "still-fenced-after-promotion")

        # The warmed client still has a connection to the old primary. Its explicit
        # NOREPLICAS response must reset the Sentinel pool and safely retry against
        # the newly elected master; ambiguous transport failures are never retried.
        recovered_id = managed.xadd(
            stream,
            {"phase": "after-partition", "event_id": value},
        )
        assert recovered_id
        assert replica.xrange(stream, min=recovered_id, max=recovered_id)
        assert replica.get(stale_key) is None

        # Restore the old primary's links. Sentinel should reconfigure it as a
        # replica, and writes committed on the promoted master must then replicate.
        _remove_partition(container, installed_rules)
        installed_rules.clear()
        _wait_until(
            lambda: (
                primary.info("replication").get("role") == "slave"
                and primary.info("replication").get("master_host") == replica_host
                and primary.info("replication").get("master_link_status") == "up"
            ),
            timeout=60,
            description="Former primary rejoin as a synchronized replica",
        )
        replica.set(promoted_key, value)
        _wait_until(
            lambda: primary.get(promoted_key) == value,
            timeout=20,
            description="Replication from promoted master to rejoined former primary",
        )
        assert primary.get(stale_key) is None
    finally:
        _remove_partition(container, installed_rules)
        for client in (replica, primary):
            if client is None:
                continue
            try:
                client.delete(marker_key, stale_key, promoted_key, stream)
            except redis.RedisError:
                pass
            client.close()
        managed.close()
