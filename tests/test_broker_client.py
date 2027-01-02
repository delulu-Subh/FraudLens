from __future__ import annotations

import pytest
from redis import Redis
from redis.connection import SSLConnection

from fraudlens.broker_client import ManagedSentinelRedis, create_broker_client
from fraudlens.config import Settings


def _settings():
    sentinel_template = (
        "rediss://sentinel-app:sentinel-secret@sentinel-1.example:26379/0"
        "?ssl_cert_reqs=required&ssl_ca_certs=/run/secrets/redis-ca.pem"
    )
    urls = tuple(
        sentinel_template.replace("sentinel-1.example", f"sentinel-{index}.example")
        for index in range(1, 4)
    )
    return Settings(
        broker_sentinel_urls=urls,
        broker_sentinel_master_name="fraudlens-master",
        broker_sentinel_data_url=(
            "rediss://fraudlens:node-secret@unused-seed.example:6379/2"
            "?ssl_cert_reqs=required&ssl_ca_certs=/run/secrets/redis-ca.pem"
        ),
        broker_sentinel_min_other_sentinels=1,
    )


def test_direct_broker_mode_remains_backward_compatible():
    client = create_broker_client(Settings(broker_url="redis://127.0.0.1:6379/2"))
    assert isinstance(client, Redis)
    assert client.connection_pool.connection_kwargs["host"] == "127.0.0.1"
    assert client.connection_pool.connection_kwargs["db"] == 2
    assert client.connection_pool.connection_kwargs["decode_responses"] is True
    client.close()


def test_sentinel_client_uses_separate_tls_acl_credentials():
    client = create_broker_client(_settings())
    manager = client.sentinel_manager

    assert isinstance(client, ManagedSentinelRedis)
    assert len(client.sentinel_clients) == 3
    assert client.sentinel_addresses == (
        ("sentinel-1.example", 26379),
        ("sentinel-2.example", 26379),
        ("sentinel-3.example", 26379),
    )
    assert manager.min_other_sentinels == 1
    assert client.sentinel_addresses == (
        ("sentinel-1.example", 26379),
        ("sentinel-2.example", 26379),
        ("sentinel-3.example", 26379),
    )
    assert manager.sentinel_kwargs["username"] == "sentinel-app"
    assert manager.sentinel_kwargs["password"] == "sentinel-secret"
    assert manager.sentinel_kwargs["ssl"] is True
    assert all(node.connection_pool.connection_class is SSLConnection for node in manager.sentinels)
    assert manager.sentinel_kwargs["ssl_cert_reqs"] == "required"
    assert manager.sentinel_kwargs["ssl_ca_certs"] == "/run/secrets/redis-ca.pem"
    assert manager.connection_kwargs["username"] == "fraudlens"
    assert manager.connection_kwargs["password"] == "node-secret"
    assert manager.connection_kwargs["ssl"] is True
    assert client.managed_client.connection_pool.connection_class.__name__ == "SentinelManagedSSLConnection"
    assert manager.connection_kwargs["ssl_cert_reqs"] == "required"
    assert manager.connection_kwargs["ssl_ca_certs"] == "/run/secrets/redis-ca.pem"
    assert manager.connection_kwargs["db"] == 2
    assert client.managed_client.connection_pool.check_connection is True
    assert [node.connection_pool.connection_kwargs["host"] for node in client.sentinel_clients] == [
        "sentinel-1.example",
        "sentinel-2.example",
        "sentinel-3.example",
    ]
    client.close()


def test_sentinel_client_rejects_inconsistent_control_plane_credentials():
    settings = _settings()
    inconsistent = Settings(
        broker_sentinel_urls=(
            settings.broker_sentinel_urls[0],
            settings.broker_sentinel_urls[1].replace("sentinel-secret", "different-secret"),
            settings.broker_sentinel_urls[2],
        ),
        broker_sentinel_master_name=settings.broker_sentinel_master_name,
        broker_sentinel_data_url=settings.broker_sentinel_data_url,
        broker_sentinel_min_other_sentinels=1,
    )
    with pytest.raises(RuntimeError, match="same authentication and TLS options"):
        create_broker_client(inconsistent)


def test_sentinel_client_rejects_duplicate_sentinel_endpoints():
    settings = _settings()
    duplicate = Settings(
        broker_sentinel_urls=(
            settings.broker_sentinel_urls[0],
            settings.broker_sentinel_urls[0],
            settings.broker_sentinel_urls[2],
        ),
        broker_sentinel_master_name=settings.broker_sentinel_master_name,
        broker_sentinel_data_url=settings.broker_sentinel_data_url,
        broker_sentinel_min_other_sentinels=1,
    )
    with pytest.raises(RuntimeError, match="unique"):
        create_broker_client(duplicate)


def test_sentinel_client_closes_master_and_control_plane_clients(monkeypatch):
    client = create_broker_client(_settings())
    master = client.managed_client
    sentinel_clients = list(client.sentinel_clients)
    assert len(sentinel_clients) == 3
    close_calls = []

    monkeypatch.setattr(master, "close", lambda: close_calls.append("master"))
    for index, sentinel_client in enumerate(sentinel_clients):
        monkeypatch.setattr(
            sentinel_client,
            "close",
            lambda index=index: close_calls.append(f"sentinel-{index}"),
        )

    client.close()
    client.close()

    assert close_calls == ["master", "sentinel-0", "sentinel-1", "sentinel-2"]

def test_sentinel_client_refreshes_cached_master_only_after_noreplicas():
    from redis.exceptions import ResponseError

    class FakePool:
        def __init__(self):
            self.disconnect_calls = []
            self.reset_calls = 0

        def disconnect(self, inuse_connections=False):
            self.disconnect_calls.append(inuse_connections)

        def reset(self):
            self.reset_calls += 1

    class FakeClient:
        def __init__(self):
            self.connection_pool = FakePool()
            self.calls = 0

        def xadd(self, *args, **kwargs):
            self.calls += 1
            if self.calls == 1:
                raise ResponseError("NOREPLICAS Not enough good replicas to write.")
            return "1700000000000-0"

    raw = FakeClient()
    client = ManagedSentinelRedis(raw, sentinel_manager=object(), sentinel_clients=[])
    assert client.xadd("fraudlens:events", {"event_id": "stable-id"}) == "1700000000000-0"
    assert raw.calls == 2
    assert raw.connection_pool.disconnect_calls == [True]
    assert raw.connection_pool.reset_calls == 1


def test_sentinel_client_does_not_retry_ambiguous_or_unrelated_errors():
    from redis.exceptions import ConnectionError, ResponseError

    class FakePool:
        def __init__(self):
            self.disconnect_calls = 0
            self.reset_calls = 0

        def disconnect(self, inuse_connections=False):
            self.disconnect_calls += 1

        def reset(self):
            self.reset_calls += 1

    class FakeClient:
        def __init__(self, error):
            self.connection_pool = FakePool()
            self.error = error
            self.calls = 0

        def xadd(self, *_args, **_kwargs):
            self.calls += 1
            raise self.error

    for error in (
        ConnectionError("connection reset after command dispatch"),
        ResponseError("ERR wrong number of arguments"),
    ):
        raw = FakeClient(error)
        client = ManagedSentinelRedis(raw, sentinel_manager=object(), sentinel_clients=[])
        with pytest.raises(type(error)):
            client.xadd("fraudlens:events", {"event_id": "stable-id"})
        assert raw.calls == 1
        assert raw.connection_pool.disconnect_calls == 0
        assert raw.connection_pool.reset_calls == 0

