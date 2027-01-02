from __future__ import annotations

import multiprocessing
import os

from fraudlens.broker_resilience import BrokerCircuitBreaker, BrokerCircuitOpen
from fraudlens.feature_provider import FeatureProviderError, _IssuerCircuitBreaker


def _probe_process_breaker(kind: str, trip_breaker: bool, sender) -> None:
    if kind == "issuer":
        breaker = _IssuerCircuitBreaker(
            failure_threshold=1,
            reset_timeout_seconds=30,
        )
        open_errors = (FeatureProviderError,)
    else:
        breaker = BrokerCircuitBreaker(
            failure_threshold=1,
            reset_timeout_seconds=30,
        )
        open_errors = (BrokerCircuitOpen,)

    if trip_breaker:
        breaker.record_failure()
    try:
        breaker.before_call()
    except open_errors:
        state = "open"
    else:
        state = "closed"
    sender.send((os.getpid(), state))
    sender.close()


def test_spawned_workers_keep_issuer_and_broker_breakers_process_local():
    context = multiprocessing.get_context("spawn")
    cases = [
        (kind, should_trip)
        for kind in ("issuer", "broker")
        for should_trip in (True, False)
    ]
    workers = []

    try:
        for kind, should_trip in cases:
            receiver, sender = context.Pipe(duplex=False)
            process = context.Process(
                target=_probe_process_breaker,
                args=(kind, should_trip, sender),
            )
            process.start()
            sender.close()
            workers.append((kind, should_trip, process, receiver))

        observed = {}
        for kind, should_trip, process, receiver in workers:
            assert receiver.poll(20), f"{kind} worker did not return its breaker state."
            pid, state = receiver.recv()
            process.join(20)
            assert process.exitcode == 0
            expected = "open" if should_trip else "closed"
            assert state == expected
            observed[(kind, should_trip)] = pid
            receiver.close()

        assert len(set(observed.values())) == len(cases)
    finally:
        for _kind, _should_trip, process, receiver in workers:
            if process.is_alive():
                process.terminate()
            process.join(5)
            if not receiver.closed:
                receiver.close()
