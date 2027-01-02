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
        self._failure_count: dict[str, int] = {}
        self._opened_at: dict[str, float] = {}
        self._probe_in_flight: set[str] = set()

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
            now = self._clock()
            return any(
                now - opened_at < self.reset_timeout_seconds
                for opened_at in self._opened_at.values()
            )

    def is_open_for(self, command: str) -> bool:
        with self._lock:
            opened_at = self._opened_at.get(command)
            return (
                opened_at is not None
                and self._clock() - opened_at < self.reset_timeout_seconds
            )

    def before_call(self, command: str = "default") -> None:
        now = self._clock()
        with self._lock:
            opened_at = self._opened_at.get(command)
            if opened_at is None:
                return
            if now - opened_at < self.reset_timeout_seconds:
                raise BrokerCircuitOpen(
                    f"Redis broker circuit for {command} is open; retry later."
                )
            if command in self._probe_in_flight:
                raise BrokerCircuitOpen(
                    f"Redis broker circuit for {command} is half-open; recovery probe is in progress."
                )
            self._probe_in_flight.add(command)

    def record_success(self, command: str = "default") -> None:
        with self._lock:
            self._failure_count[command] = 0
            self._opened_at.pop(command, None)
            self._probe_in_flight.discard(command)

    def record_failure(self, command: str = "default") -> None:
        now = self._clock()
        with self._lock:
            was_probe = command in self._probe_in_flight
            self._probe_in_flight.discard(command)
            failures = self._failure_count.get(command, 0) + 1
            self._failure_count[command] = failures
            if was_probe or failures >= self.failure_threshold:
                self._opened_at[command] = now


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
        return self.breaker.is_open_for("xadd")

    def __getattr__(self, name: str) -> Any:
        target = getattr(self._client, name)
        if name not in self._COMMANDS or not callable(target):
            return target

        def guarded_call(*args, **kwargs):
            self.breaker.before_call(name)
            try:
                result = target(*args, **kwargs)
            except Exception as exc:
                # Existing consumer groups are an expected idempotent condition.
                if name == "xgroup_create" and "BUSYGROUP" in str(exc):
                    self.breaker.record_success(name)
                    raise
                self.breaker.record_failure(name)
                raise BrokerCommandError(
                    f"Redis command {name} failed ({type(exc).__name__})."
                ) from None
            self.breaker.record_success(name)
            return result

        return guarded_call
