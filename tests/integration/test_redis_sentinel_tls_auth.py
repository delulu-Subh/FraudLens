from __future__ import annotations

import os
import uuid

import pytest
import redis
from redis.connection import SSLConnection

from fraudlens.broker_client import ManagedSentinelRedis, create_broker_client
from fraudlens.config import Settings


def test_real_sentinel_broker_uses_verified_tls_and_separate_acl_identities():
    if not os.getenv("FRAUDLENS_BROKER_SENTINEL_URLS"):
        pytest.skip("Live TLS Sentinel endpoints are supplied only by the dedicated CI job.")
    settings = Settings.from_env()
    assert settings.broker_sentinel_urls
    assert all("ssl_check_hostname=true" in url for url in settings.broker_sentinel_urls)
    assert "ssl_check_hostname=true" in (settings.broker_sentinel_data_url or "")
    client = create_broker_client(settings)
    marker = f"fraudlens:tls-itg:{uuid.uuid4().hex}"
    stream = f"{marker}:events"
    unauthenticated_sentinel = redis.Redis(
        host="sentinel-1",
        port=26379,
        ssl=True,
        ssl_ca_certs="/tls/ca.crt",
        ssl_cert_reqs="required",
        ssl_check_hostname=True,
        socket_connect_timeout=3,
        socket_timeout=3,
    )
    unauthenticated_data = redis.Redis(
        host="redis-primary",
        port=6379,
        ssl=True,
        ssl_ca_certs="/tls/ca.crt",
        ssl_cert_reqs="required",
        ssl_check_hostname=True,
        socket_connect_timeout=3,
        socket_timeout=3,
    )
    try:
        assert isinstance(client, ManagedSentinelRedis)
        assert len(client.sentinel_clients) == 3
        assert client.sentinel_manager.discover_master("fraudlens-master") == (
            "redis-primary",
            6379,
        )

        # Both control-plane and data-node connections must be TLS connections
        # created by redis-py's Sentinel-aware connection classes.
        for sentinel_client in client.sentinel_clients:
            pool = sentinel_client.connection_pool
            assert pool.connection_class is SSLConnection
            assert pool.connection_kwargs["ssl_cert_reqs"] == "required"
            assert pool.connection_kwargs["ssl_check_hostname"] is True

        data_pool = client.managed_client.connection_pool
        assert data_pool.connection_class.__name__ == "SentinelManagedSSLConnection"
        assert data_pool.connection_kwargs["ssl_cert_reqs"] == "required"
        assert data_pool.connection_kwargs["ssl_check_hostname"] is True

        # Exercise actual authenticated Sentinel discovery and broker commands.
        assert client.ping() is True
        assert client.set(marker, "tls-acl-ok", ex=60) is True
        assert client.get(marker) == "tls-acl-ok"
        entry_id = client.xadd(stream, {"phase": "tls-acl"})
        entries = client.xrange(stream, min=entry_id, max=entry_id)
        assert entries == [(entry_id, {"phase": "tls-acl"})]

        # The default user is disabled on both the Sentinel and Redis data nodes.
        with pytest.raises(redis.exceptions.AuthenticationError):
            unauthenticated_sentinel.ping()
        with pytest.raises(redis.exceptions.AuthenticationError):
            unauthenticated_data.ping()
    finally:
        try:
            client.delete(marker, stream)
        except redis.exceptions.RedisError:
            pass
        client.close()
        unauthenticated_sentinel.close()
        unauthenticated_data.close()
