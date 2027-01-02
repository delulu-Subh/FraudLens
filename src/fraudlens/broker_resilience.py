"""Per-process circuit breaking for Redis Streams operations."""

from __future__ import annotations

import math
import os
import threading
import time
from typing import Any


class BrokerCircuitOpen(RuntimeError):
    """Raised when Redis operations are temporarily blocked by the circuit breaker."""


class BrokerCommandError(RuntimeError):
    """Sanitized Redis command failure; never includes connector exception text."""


class BrokerCircuitBreaker:
    """Thread-safe CLOSED/OPEN/HALF-OPEN breaker for one broker client process."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        reset_timeout_seconds: float = 30.0,
        clock=None,
    ):
        if (
            isinstance(failure_threshold, bool)
            or not isinstance(failure_threshold, int)
            or not 1 <= failure_threshold <= 20
        ):
            raise RuntimeError("Broker circuit-breaker failure threshold must be between 1 and 20.")
        try:
            reset_timeout = float(reset_timeout_seconds)
        except (TypeError, ValueError):
            raise RuntimeError("Broker circuit-breaker reset timeout must be numeric.") from None
        if not math.isfinite(reset_timeout) or not 1.0 <= reset_timeout <= 300.0:
            raise RuntimeError("Broker circuit-breaker reset timeout must be between 1 and 300 seconds.")

        self.failure_threshold = failure_threshold
        self.reset_timeout_seconds = reset_timeout
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._failure_count = 0
        self._opened_at: float | None = None
        self._probe_in_flight = False

    @classmethod
    def from_env(cls) -> BrokerCircuitBreaker:
        try:
            threshold = int(os.getenv("FRAUDLENS_BROKER_CIRCUIT_FAILURE_THRESHOLD", "5"))
            reset_timeout = float(
                os.getenv("FRAUDLENS_BROKER_CIRCUIT_RESET_TIMEOUT_SECONDS", "30")
            )
        except ValueError:
            raise RuntimeError("Broker circuit-breaker settings must be numeric.") from None
        return cls(failure_threshold=threshold, reset_timeout_seconds=reset_timeout)

    @property
    def is_open(self) -> bool:
        with self._lock:
            return (
                self._opened_at is not None
                and self._clock() - self._opened_at < self.reset_timeout_seconds
            )

    def before_call(self) -> None:
        now = self._clock()
        with self._lock:
            if self._opened_at is None:
                return
            if now - self._opened_at < self.reset_timeout_seconds:
                raise BrokerCircuitOpen("Redis broker circuit is open; retry later.")
            if self._probe_in_flight:
                raise BrokerCircuitOpen(
                    "Redis broker circuit is half-open; recovery probe is in progress."
                )
            self._probe_in_flight = True

    def record_success(self) -> None:
        with self._lock:
            self._failure_count = 0
            self._opened_at = None
            self._probe_in_flight = False

    def record_failure(self) -> None:
        now = self._clock()
        with self._lock:
            was_probe = self._probe_in_flight
            self._probe_in_flight = False
            self._failure_count += 1
            if was_probe or self._failure_count >= self.failure_threshold:
                self._opened_at = now


class CircuitBreakingRedis:
    """Proxy selected Redis Streams commands through a shared process-local breaker."""

    _COMMANDS = frozenset(
        {"xadd", "xgroup_create", "xautoclaim", "xreadgroup", "xack", "xpending_range"}
    )

    def __init__(self, client, *, breaker: BrokerCircuitBreaker | None = None):
        self._client = client
        self.breaker = breaker or BrokerCircuitBreaker.from_env()

    @property
    def is_open(self) -> bool:
        return self.breaker.is_open

    def __getattr__(self, name: str) -> Any:
        target = getattr(self._client, name)
        if name not in self._COMMANDS or not callable(target):
            return target

        def guarded_call(*args, **kwargs):
            self.breaker.before_call()
            try:
                result = target(*args, **kwargs)
            except Exception as exc:
                # Existing consumer groups are an expected idempotent condition.
                if name == "xgroup_create" and "BUSYGROUP" in str(exc):
                    self.breaker.record_success()
                    raise
                self.breaker.record_failure()
                raise BrokerCommandError(
                    f"Redis command {name} failed ({type(exc).__name__})."
                ) from None
            self.breaker.record_success()
            return result

        return guarded_call
