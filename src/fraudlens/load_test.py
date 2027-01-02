"""Concurrent HTTP load test for the FraudLens transaction-ingestion endpoint.

Use synthetic/anonymized data and an isolated local or staging environment only.
The script deliberately performs no retries so latency and error counts remain
interpretable.
"""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import math
import os
import statistics
import threading
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import UTC, datetime
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse
from uuid import uuid4


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_base_url(base_url: str):
    parsed = urlparse(base_url)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "Base URL must be an absolute HTTP(S) URL without credentials, query or fragment."
        )
    if parsed.scheme == "http" and not _is_loopback_host(parsed.hostname):
        raise ValueError("HTTP load testing is permitted only for loopback hosts; use HTTPS otherwise.")
    return parsed


def load_payload_template(path: Path) -> dict[str, Any]:
    """Load a feature-schema envelope; never accept caller-supplied facts."""
    try:
        template = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read load-test payload JSON: {exc}") from exc
    if not isinstance(template, dict):
        raise ValueError("The load-test payload must be a JSON object.")
    if "facts" in template:
        raise ValueError("Do not include facts in a load-test payload; use the trusted adapter.")
    schema_version = template.get("schema_version")
    if not isinstance(schema_version, str) or not schema_version or len(schema_version) > 32:
        raise ValueError("Payload schema_version must be a non-empty string of at most 32 characters.")
    features = template.get("features")
    if features is not None and not isinstance(features, dict):
        raise ValueError("Optional development features must be a JSON object.")
    return template


def build_event_payload(
    template: dict[str, Any],
    *,
    include_development_features: bool = False,
) -> dict[str, Any]:
    """Create a fresh, idempotency-safe transaction event from a template."""
    payload: dict[str, Any] = {
        "transaction_id": f"loadtest-{uuid4().hex}",
        "event_time": datetime.now(UTC).isoformat(),
        "schema_version": template["schema_version"],
    }
    scenario = template.get("scenario")
    if isinstance(scenario, str):
        payload["scenario"] = scenario[:80]
    if include_development_features:
        features = template.get("features")
        if not isinstance(features, dict) or not features:
            raise ValueError(
                "A non-empty features object is required with --include-development-features."
            )
        payload["features"] = features
    return payload


def percentile(values: list[float], quantile: float) -> float | None:
    """Return a nearest-rank percentile, or None when there are no samples."""
    if not values:
        return None
    if not 0 < quantile <= 100:
        raise ValueError("quantile must be greater than 0 and at most 100.")
    ordered = sorted(values)
    index = max(0, math.ceil((quantile / 100) * len(ordered)) - 1)
    return ordered[index]


class ClientCredentialsTokenProvider:
    """Thread-safe OAuth2 client_credentials token cache for staging load tests."""

    def __init__(
        self,
        *,
        token_url: str,
        client_id: str,
        client_secret: str,
        timeout_seconds: float,
    ):
        parsed = urlparse(token_url)
        host = parsed.hostname or ""
        is_loopback = host in {"localhost", "127.0.0.1", "::1"}
        if parsed.scheme != "https" and not (parsed.scheme == "http" and is_loopback):
            raise ValueError("Producer client credentials may only be exchanged over HTTPS.")
        if (
            not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("OAuth token URL must be an absolute URL without embedded credentials.")
        if not client_id or not client_secret:
            raise ValueError("Producer client ID and secret are required.")
        if timeout_seconds <= 0:
            raise ValueError("OAuth token timeout must be positive.")
        self.token_url = token_url
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout_seconds = timeout_seconds
        self._lock = threading.Lock()
        self._access_token: str | None = None
        self._expires_at = 0.0

    def __call__(self) -> str:
        with self._lock:
            if (
                self._access_token is not None
                and time.monotonic() < self._expires_at - 45
            ):
                return self._access_token
            self._refresh()
            if self._access_token is None:
                raise RuntimeError("OAuth token exchange returned no access token.")
            return self._access_token

    def _refresh(self) -> None:
        parsed = urlparse(self.token_url)
        connection_type = HTTPSConnection if parsed.scheme == "https" else HTTPConnection
        connection = None
        credential = base64.b64encode(
            f"{self.client_id}:{self.client_secret}".encode()
        ).decode("ascii")
        body = urlencode(
            {
                "grant_type": "client_credentials",
                "scope": "transactions:write",
            }
        ).encode("ascii")
        try:
            connection = connection_type(
                parsed.hostname,
                parsed.port,
                timeout=self.timeout_seconds,
            )
            path = parsed.path or "/"
            connection.request(
                "POST",
                path,
                body=body,
                headers={
                    "Authorization": f"Basic {credential}",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                    "Cache-Control": "no-store",
                },
            )
            response = connection.getresponse()
            response_body = response.read(65_537)
            if response.status != 200 or len(response_body) > 65_536:
                raise RuntimeError("OAuth token exchange failed.")
            payload = json.loads(response_body)
            if not isinstance(payload, dict):
                raise RuntimeError("OAuth token response is invalid.")
            access_token = payload.get("access_token")
            expires_in = payload.get("expires_in")
            token_type = payload.get("token_type")
            scope = str(payload.get("scope", "")).split()
            if (
                not isinstance(access_token, str)
                or not access_token
                or token_type != "Bearer"  # nosec B105 - OAuth2 protocol token type, not a credential
                or not isinstance(expires_in, int)
                or not 60 <= expires_in <= 3600
                or "transactions:write" not in scope
            ):
                raise RuntimeError("OAuth token response does not match the producer contract.")
            self._access_token = access_token
            self._expires_at = time.monotonic() + expires_in
        except (HTTPException, OSError, TimeoutError, ValueError, TypeError) as exc:
            raise RuntimeError("OAuth token exchange could not be completed.") from exc
        finally:
            if connection is not None:
                connection.close()


def _post_one(
    endpoint: str,
    token: str | None,
    template: dict[str, Any],
    include_development_features: bool,
    timeout_seconds: float,
    token_provider: Callable[[], str] | None = None,
    scheduled_at: float | None = None,
) -> dict[str, Any]:
    worker_started = time.perf_counter()
    schedule_lag_ms = (
        max(0.0, (worker_started - scheduled_at) * 1000)
        if scheduled_at is not None
        else None
    )
    payload = build_event_payload(
        template,
        include_development_features=include_development_features,
    )
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    parsed = urlparse(endpoint)
    connection_type = HTTPSConnection if parsed.scheme == "https" else HTTPConnection
    connection = None
    started = time.perf_counter()
    status: int | None = None
    error_type: str | None = None
    try:
        if not parsed.hostname:
            raise ValueError("Load-test endpoint must include a hostname.")
        connection = connection_type(parsed.hostname, parsed.port, timeout=timeout_seconds)
        request_path = parsed.path or "/"
        if parsed.query:
            request_path = f"{request_path}?{parsed.query}"
        access_token = token_provider() if token_provider is not None else token
        if not access_token:
            raise ValueError("A producer access token is required.")
        connection.request(
            "POST",
            request_path,
            body=body,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        response = connection.getresponse()
        response.read()
        status = response.status
    except (HTTPException, OSError, TimeoutError, ValueError, RuntimeError) as exc:
        error_type = type(exc).__name__
    finally:
        if connection is not None:
            connection.close()
    elapsed_ms = (time.perf_counter() - started) * 1000
    return {
        "status": status,
        "error_type": error_type,
        "latency_ms": elapsed_ms,
        "schedule_lag_ms": schedule_lag_ms,
        "success": status is not None and 200 <= status < 300,
    }


def run_load_test(
    *,
    base_url: str,
    token: str | None,
    template: dict[str, Any],
    requests: int,
    concurrency: int,
    timeout_seconds: float,
    include_development_features: bool = False,
    token_provider: Callable[[], str] | None = None,
    target_rps: float | None = None,
    max_in_flight: int | None = None,
) -> dict[str, Any]:
    if (
        isinstance(requests, bool)
        or not isinstance(requests, int)
        or requests < 1
        or isinstance(concurrency, bool)
        or not isinstance(concurrency, int)
        or concurrency < 1
    ):
        raise ValueError("requests and concurrency must be positive integers.")
    _validate_base_url(base_url)
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise ValueError("timeout_seconds must be a finite positive number.")
    if not token and token_provider is None:
        raise ValueError("A static producer access token or OAuth token provider is required.")

    if target_rps is not None and (
        isinstance(target_rps, bool)
        or not isinstance(target_rps, (int, float))
        or not math.isfinite(target_rps)
        or target_rps <= 0
    ):
        raise ValueError("target_rps must be a finite positive number when supplied.")
    if max_in_flight is None:
        max_in_flight = concurrency * 2
    if (
        isinstance(max_in_flight, bool)
        or not isinstance(max_in_flight, int)
        or max_in_flight < concurrency
    ):
        raise ValueError("max_in_flight must be an integer greater than or equal to concurrency.")

    target_rate = float(target_rps) if target_rps is not None else None
    interval_seconds = 1.0 / target_rate if target_rate is not None else None
    endpoint = f"{base_url.rstrip('/')}/api/transactions"
    started = time.perf_counter()
    next_due = started
    results: list[dict[str, Any]] = []
    pending = set()
    max_in_flight_observed = 0

    def collect(done) -> None:
        for future in done:
            pending.remove(future)
            results.append(future.result())

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        for _ in range(requests):
            scheduled_at = None
            if target_rate is not None:
                while True:
                    remaining = next_due - time.perf_counter()
                    if remaining <= 0:
                        break
                    if pending:
                        done, _ = wait(
                            pending,
                            timeout=remaining,
                            return_when=FIRST_COMPLETED,
                        )
                        if done:
                            collect(done)
                    else:
                        time.sleep(remaining)
                scheduled_at = next_due

            while len(pending) >= max_in_flight:
                done, _ = wait(pending, return_when=FIRST_COMPLETED)
                collect(done)

            submitted_at = time.perf_counter()
            future = executor.submit(
                _post_one,
                endpoint,
                token,
                template,
                include_development_features,
                float(timeout_seconds),
                token_provider,
                scheduled_at,
            )
            pending.add(future)
            max_in_flight_observed = max(max_in_flight_observed, len(pending))

            if interval_seconds is not None:
                # Saturation shifts the schedule forward rather than emitting catch-up bursts.
                next_due = max(next_due, submitted_at) + interval_seconds

        while pending:
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            collect(done)

    elapsed_seconds = time.perf_counter() - started
    latencies = [float(item["latency_ms"]) for item in results]
    schedule_lags = [
        float(item["schedule_lag_ms"])
        for item in results
        if item.get("schedule_lag_ms") is not None
    ]
    status_counts = Counter(
        str(item["status"]) if item["status"] is not None else f"network:{item['error_type']}"
        for item in results
    )
    successful = sum(1 for item in results if item["success"])
    failed = len(results) - successful

    def summarize(values: list[float]) -> dict[str, float | None]:
        return {
            "min": round(min(values), 3) if values else None,
            "mean": round(statistics.fmean(values), 3) if values else None,
            "p50": round(percentile(values, 50), 3) if values else None,
            "p95": round(percentile(values, 95), 3) if values else None,
            "p99": round(percentile(values, 99), 3) if values else None,
            "max": round(max(values), 3) if values else None,
        }

    return {
        "target": endpoint,
        "requests": len(results),
        "concurrency": concurrency,
        "max_in_flight_limit": max_in_flight,
        "max_in_flight_observed": max_in_flight_observed,
        "rate_mode": "paced" if target_rate is not None else "closed_loop",
        "target_requests_per_second": round(target_rate, 3) if target_rate is not None else None,
        "duration_seconds": round(elapsed_seconds, 3),
        "throughput_requests_per_second": round(len(results) / elapsed_seconds, 3)
        if elapsed_seconds > 0
        else 0,
        "successful_requests": successful,
        "failed_requests": failed,
        "status_counts": dict(sorted(status_counts.items())),
        "latency_ms": summarize(latencies),
        "schedule_lag_ms": summarize(schedule_lags),
        "retries": 0,
        "notes": [
            "Latency includes the HTTP response body read; it excludes client-side payload construction.",
            "No retry is performed; non-2xx and network failures count as failures.",
            "Paced mode submits at the requested target rate, bounded by max_in_flight; it does not send catch-up bursts.",
            "Schedule lag measures worker-start delay from each target submission slot; rising lag indicates offered load exceeds available client or service capacity.",
            "Throughput is completed HTTP attempts per second over the full run, not payment-network authorization capacity.",
            "Use synthetic/anonymized events and an isolated local or staging environment.",
        ],
    }

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Measure FraudLens transaction-ingestion latency and throughput."
    )
    parser.add_argument("--base-url", required=True, help="Base URL of the local/staging FraudLens instance.")
    parser.add_argument("--payload", type=Path, required=True, help="JSON file with schema_version and optional features.")
    parser.add_argument("--requests", type=int, default=1000, help="Number of events to send (default: 1000).")
    parser.add_argument("--concurrency", type=int, default=20, help="Concurrent requests (default: 20).")
    parser.add_argument(
        "--target-rps",
        type=float,
        help="Optional paced target request-start rate; omitted mode runs continuously at the concurrency limit.",
    )
    parser.add_argument(
        "--max-in-flight",
        type=int,
        help="Maximum submitted but unfinished requests (default: 2 x concurrency; must be >= concurrency).",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds.")
    parser.add_argument("--output", type=Path, help="Optional path for the JSON results report.")
    parser.add_argument(
        "--include-development-features",
        action="store_true",
        help="Send payload.features for the development PCA simulator only; never use in production.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        _validate_base_url(args.base_url)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    if args.timeout <= 0:
        raise SystemExit("--timeout must be positive.")
    client_id = os.getenv("FRAUDLENS_PRODUCER_CLIENT_ID")
    client_secret = os.getenv("FRAUDLENS_PRODUCER_CLIENT_SECRET")
    token_provider = None
    token = os.getenv("FRAUDLENS_PRODUCER_ACCESS_TOKEN") or os.getenv("FRAUDLENS_PRODUCER_TOKEN")
    if bool(client_id) != bool(client_secret):
        raise SystemExit("Set both FRAUDLENS_PRODUCER_CLIENT_ID and FRAUDLENS_PRODUCER_CLIENT_SECRET.")
    if client_id and client_secret:
        try:
            token_provider = ClientCredentialsTokenProvider(
                token_url=f"{args.base_url.rstrip('/')}/oauth/token",
                client_id=client_id,
                client_secret=client_secret,
                timeout_seconds=args.timeout,
            )
            token = None
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
    if not token and token_provider is None:
        raise SystemExit(
            "Set FRAUDLENS_PRODUCER_ACCESS_TOKEN, FRAUDLENS_PRODUCER_TOKEN (local dev), "
            "or producer client ID and secret."
        )
    try:
        template = load_payload_template(args.payload)
        report = run_load_test(
            base_url=args.base_url,
            token=token,
            token_provider=token_provider,
            template=template,
            requests=args.requests,
            concurrency=args.concurrency,
            timeout_seconds=args.timeout,
            include_development_features=args.include_development_features,
            target_rps=args.target_rps,
            max_in_flight=args.max_in_flight,
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    rendered = json.dumps(report, indent=2)
    print(rendered)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    return 0 if report["failed_requests"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
