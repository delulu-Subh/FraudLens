from __future__ import annotations

import os

import pytest


def test_redis_aof_persists_stream_and_consumer_pending_state_across_restart():
    phase = os.getenv("FRAUDLENS_TEST_REDIS_PERSISTENCE_PHASE")
    if phase not in {"seed", "verify"}:
        pytest.skip("Run in the dedicated Redis AOF persistence CI job.")

    import redis

    url = os.getenv("FRAUDLENS_TEST_REDIS_URL", "redis://127.0.0.1:6379/15")
    client = redis.Redis.from_url(url, decode_responses=True, socket_connect_timeout=3, socket_timeout=3)
    run_id = os.getenv("GITHUB_RUN_ID", "local")
    marker_key = f"fraudlens:aof:{run_id}:marker"
    stream_key = f"fraudlens:aof:{run_id}:events"
    group = f"fraudlens-aof-{run_id}"
    consumer = "persistence-worker"

    try:
        assert client.ping() is True
        assert int(client.info("persistence").get("aof_enabled", 0)) == 1
        assert client.config_get("appendfsync").get("appendfsync") == "always"

        if phase == "seed":
            client.delete(marker_key, stream_key)
            client.set(marker_key, f"durable-{run_id}")
            client.xgroup_create(stream_key, group, id="0", mkstream=True)
            entry_id = client.xadd(stream_key, {"event_id": run_id, "state": "awaiting-ack"})
            delivered = client.xreadgroup(
                group, consumer, {stream_key: ">"}, count=1, block=1000
            )
            assert delivered and delivered[0][1][0][0] == entry_id
            pending = client.xpending(stream_key, group)
            assert pending["pending"] == 1
            assert pending["consumers"][0]["name"] == consumer
        else:
            assert client.get(marker_key) == f"durable-{run_id}"
            entries = client.xrange(stream_key)
            assert len(entries) == 1
            entry_id, fields = entries[0]
            assert fields == {"event_id": run_id, "state": "awaiting-ack"}
            groups = client.xinfo_groups(stream_key)
            assert len(groups) == 1
            assert groups[0]["name"] == group
            pending = client.xpending(stream_key, group)
            assert pending["pending"] == 1
            assert pending["consumers"][0]["name"] == consumer
            assert client.xack(stream_key, group, entry_id) == 1
            assert client.xpending(stream_key, group)["pending"] == 0
            assert client.get(marker_key) == f"durable-{run_id}"
    finally:
        client.close()
