"""Redis broker client construction for direct and Sentinel-managed deployments."""

from __future__ import annotations

import threading
from typing import Any
from urllib.parse import urlsplit

from fraudlens.config import Settings


class ManagedSentinelRedis:
    """Own a Sentinel-backed Redis client and the Sentinel control-plane clients."""

    def __init__(self, client, sentinel_manager, sentinel_clients=None, sentinel_addresses=()):
        self._client = client
        self._sentinel_manager = sentinel_manager
        self._sentinel_clients = list(
            sentinel_clients if sentinel_clients is not None else sentinel_manager.sentinels
        )
        self._sentinel_addresses = tuple(sentinel_addresses)
        self._closed = False
        self._refresh_lock = threading.RLock()

    @property
    def sentinel_manager(self):
        return self._sentinel_manager

    @property
    def managed_client(self):
        return self._client

    @property
    def sentinel_clients(self):
        return tuple(self._sentinel_clients)

    @property
    def sentinel_addresses(self):
        return self._sentinel_addresses

    def _refresh_master_connection_pool(self) -> None:
        """Discard cached Sentinel connections so the next connect re-discovers the master."""
        pool = getattr(self._client, "connection_pool", None)
        disconnect = getattr(pool, "disconnect", None)
        reset = getattr(pool, "reset", None)
        if not callable(disconnect) or not callable(reset):
            raise RuntimeError("Redis Sentinel connection pool cannot be refreshed safely.")
        with self._refresh_lock:
            # Close stale connections before resetting the Sentinel proxy's cached address.
            disconnect(inuse_connections=True)
            reset()

    @staticmethod
    def _is_no_replicas_error(error: Exception) -> bool:
        # Redis returns NOREPLICAS before executing a write when replica fencing is enabled.
        # That explicit rejection is safe to retry after Sentinel master rediscovery.
        return type(error).__name__ == "ResponseError" and str(error).startswith("NOREPLICAS")

    def __getattr__(self, name: str) -> Any:
        target = getattr(self._client, name)
        if not callable(target):
            return target

        def managed_call(*args, **kwargs):
            try:
                return target(*args, **kwargs)
            except Exception as exc:
                if not self._is_no_replicas_error(exc):
                    raise
                self._refresh_master_connection_pool()
                # Retrying is safe only for NOREPLICAS: Redis explicitly rejected the
                # command, so it did not apply a possibly non-idempotent write.
                refreshed_target = getattr(self._client, name)
                return refreshed_target(*args, **kwargs)

        return managed_call

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        errors: list[str] = []
        try:
            self._client.close()
        except Exception as exc:
            errors.append(type(exc).__name__)
        for sentinel_client in self._sentinel_clients:
            try:
                sentinel_client.close()
            except Exception as exc:
                errors.append(type(exc).__name__)
        if errors:
            raise RuntimeError(
                "Redis Sentinel client cleanup failed (" + ",".join(errors) + ")."
            )


def _client_connection_options(Redis, url: str) -> tuple[dict[str, Any], type]:
    """Parse a Redis URL into Redis constructor options and its pool connection class."""
    parsed = urlsplit(url)
    if parsed.scheme not in {"redis", "rediss"} or not parsed.hostname:
        raise RuntimeError("Redis connection URL must be an absolute redis:// or rediss:// URL.")
    client = Redis.from_url(url, decode_responses=True)
    try:
        pool = client.connection_pool
        kwargs = dict(pool.connection_kwargs)
        connection_class = pool.connection_class
    finally:
        client.close()
    kwargs["decode_responses"] = True
    return kwargs, connection_class

def create_broker_client(settings: Settings):
    """Create a direct Redis client or an ACL/TLS Sentinel-managed primary client.

    Sentinel mode uses separate URLs for Sentinel control-plane and Redis data-node
    connections. The data URL's hostname/port are seed placeholders; the Sentinel
    connection pool replaces them with the currently advertised master address.
    """
    try:
        from redis import Redis
        from redis.sentinel import Sentinel
    except ImportError:
        raise

    sentinel_urls = settings.broker_sentinel_urls
    sentinel_mode = bool(
        sentinel_urls
        or settings.broker_sentinel_master_name
        or settings.broker_sentinel_data_url
    )
    if not sentinel_mode:
        if not settings.broker_url:
            raise RuntimeError("No Redis broker connection is configured.")
        return Redis.from_url(settings.broker_url, decode_responses=True)

    if (
        len(sentinel_urls) < 1
        or not settings.broker_sentinel_master_name
        or not settings.broker_sentinel_data_url
    ):
        raise RuntimeError("Redis Sentinel broker configuration is incomplete.")

    if len(set(sentinel_urls)) != len(sentinel_urls):
        raise RuntimeError("Redis Sentinel URLs must be unique.")

    addresses: list[tuple[str, int]] = []
    common_sentinel_kwargs: dict[str, Any] | None = None
    for sentinel_url in sentinel_urls:
        parsed = urlsplit(sentinel_url)
        if parsed.scheme not in {"redis", "rediss"} or not parsed.hostname:
            raise RuntimeError("Sentinel URLs must be absolute redis:// or rediss:// URLs.")
        if parsed.fragment:
            raise RuntimeError("Sentinel URLs must not contain fragments.")
        kwargs, connection_class = _client_connection_options(Redis, sentinel_url)
        host = str(kwargs.pop("host", parsed.hostname))
        port = int(kwargs.pop("port", parsed.port or 26379))
        database = kwargs.pop("db", 0)
        if int(database) != 0:
            raise RuntimeError("Redis Sentinel control-plane URLs must use database 0.")
        if (any(existing_host == host and existing_port == port for existing_host, existing_port in addresses)):
            raise RuntimeError("Redis Sentinel addresses must be unique.")
        addresses.append((host, port))
        if connection_class.__name__ == "SSLConnection":
            # Sentinel control nodes are constructed as Redis clients, whose public
            # constructor accepts ssl=True and chooses SSLConnection internally.
            kwargs["ssl"] = True
        elif connection_class.__name__ != "Connection":
            raise RuntimeError("Unsupported Redis Sentinel connection class.")
        if common_sentinel_kwargs is None:
            common_sentinel_kwargs = kwargs
        elif kwargs != common_sentinel_kwargs:
            raise RuntimeError(
                "All Sentinel URLs must use the same authentication and TLS options."
            )

    if not common_sentinel_kwargs:
        raise RuntimeError("Redis Sentinel control-plane connection settings are missing.")

    node_kwargs, node_connection_class = _client_connection_options(
        Redis, settings.broker_sentinel_data_url
    )
    node_kwargs.pop("host", None)
    node_kwargs.pop("port", None)
    if node_connection_class.__name__ == "SSLConnection":
        # SentinelConnectionPool maps ssl=True to SentinelManagedSSLConnection.
        node_kwargs["ssl"] = True
    elif node_connection_class.__name__ != "Connection":
        raise RuntimeError("Unsupported Redis data-node connection class.")
    node_kwargs.setdefault("socket_connect_timeout", 5)
    node_kwargs.setdefault("socket_timeout", 5)

    sentinel_kwargs = dict(common_sentinel_kwargs)
    sentinel_kwargs.setdefault("socket_connect_timeout", 5)
    sentinel_kwargs.setdefault("socket_timeout", 5)
    # Create and own the control-plane clients explicitly. This keeps the
    # configured Sentinel endpoints visible to the manager and gives the
    # wrapper deterministic cleanup ownership.
    sentinel_manager = Sentinel(
        [],
        min_other_sentinels=settings.broker_sentinel_min_other_sentinels,
        sentinel_kwargs=sentinel_kwargs,
        **node_kwargs,
    )
    sentinel_clients = [
        Redis(hostname, port, **sentinel_kwargs)
        for hostname, port in addresses
    ]
    if len(sentinel_clients) != len(addresses) or not sentinel_clients:
        raise RuntimeError("Redis Sentinel client construction did not retain every configured endpoint.")
    sentinel_manager.sentinels = sentinel_clients

    client = sentinel_manager.master_for(
        settings.broker_sentinel_master_name,
        decode_responses=True,
        check_connection=True,
    )
    # Keep the control-plane peer list explicit. redis-py uses this collection
    # lazily when the master connection is first requested.
    sentinel_manager.sentinels = sentinel_clients
    if len(sentinel_manager.sentinels) != len(addresses):
        raise RuntimeError("Redis Sentinel manager lost its configured peer list.")
    return ManagedSentinelRedis(
        client,
        sentinel_manager,
        sentinel_clients=sentinel_clients,
        sentinel_addresses=addresses,
    )
