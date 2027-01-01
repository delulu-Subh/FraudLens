"""Concurrent HTTP load test for the FraudLens transaction-ingestion endpoint.

Use synthetic/anonymized data and an isolated local or staging environment only.
The script deliberately performs no retries so latency and error counts remain
interpretable.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from urllib.parse import urlparse
from uuid import uuid4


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


def _post_one(
    endpoint: str,
    token: str,
    template: dict[str, Any],
    include_development_features: bool,
    timeout_seconds: float,
) -> dict[str, Any]:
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
        connection.request(
            "POST",
            request_path,
            body=body,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        response = connection.getresponse()
        response.read()
        status = response.status
    except (HTTPException, OSError, TimeoutError, ValueError) as exc:
        error_type = type(exc).__name__
    finally:
        if connection is not None:
            connection.close()
    elapsed_ms = (time.perf_counter() - started) * 1000
    return {
        "status": status,
        "error_type": error_type,
        "latency_ms": elapsed_ms,
        "success": status is not None and 200 <= status < 300,
    }


def run_load_test(
    *,
    base_url: str,
    token: str,
    template: dict[str, Any],
    requests: int,
    concurrency: int,
    timeout_seconds: float,
    include_development_features: bool = False,
) -> dict[str, Any]:
    if requests < 1 or concurrency < 1:
        raise ValueError("requests and concurrency must be positive integers.")
    endpoint = f"{base_url.rstrip('/')}/api/transactions"
    started = time.perf_counter()
    results: list[dict[str, Any]] = []

    # Bound queued futures to avoid creating one Future per request for large runs.
    batch_size = max(concurrency, concurrency * 4)
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        remaining = requests
        while remaining:
            batch_count = min(batch_size, remaining)
            futures = [
                executor.submit(
                    _post_one,
                    endpoint,
                    token,
                    template,
                    include_development_features,
                    timeout_seconds,
                )
                for _ in range(batch_count)
            ]
            for future in as_completed(futures):
                results.append(future.result())
            remaining -= batch_count

    elapsed_seconds = time.perf_counter() - started
    latencies = [float(item["latency_ms"]) for item in results]
    status_counts = Counter(
        str(item["status"]) if item["status"] is not None else f"network:{item['error_type']}"
        for item in results
    )
    successful = sum(1 for item in results if item["success"])
    failed = len(results) - successful
    return {
        "target": endpoint,
        "requests": len(results),
        "concurrency": concurrency,
        "duration_seconds": round(elapsed_seconds, 3),
        "throughput_requests_per_second": round(len(results) / elapsed_seconds, 3)
        if elapsed_seconds > 0
        else 0,
        "successful_requests": successful,
        "failed_requests": failed,
        "status_counts": dict(status_counts),
        "latency_ms": {
            "min": round(min(latencies), 3) if latencies else None,
            "mean": round(statistics.fmean(latencies), 3) if latencies else None,
            "p50": round(percentile(latencies, 50), 3) if latencies else None,
            "p95": round(percentile(latencies, 95), 3) if latencies else None,
            "p99": round(percentile(latencies, 99), 3) if latencies else None,
            "max": round(max(latencies), 3) if latencies else None,
        },
        "retries": 0,
        "notes": [
            "Latency includes the HTTP response body read.",
            "No retry is performed; non-2xx and network failures count as failures.",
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
    parsed = urlparse(args.base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise SystemExit("--base-url must be an absolute HTTP(S) URL.")
    if args.timeout <= 0:
        raise SystemExit("--timeout must be positive.")
    token = os.getenv("FRAUDLENS_PRODUCER_TOKEN")
    if not token:
        raise SystemExit("Set FRAUDLENS_PRODUCER_TOKEN in the load-test process environment.")
    try:
        template = load_payload_template(args.payload)
        report = run_load_test(
            base_url=args.base_url,
            token=token,
            template=template,
            requests=args.requests,
            concurrency=args.concurrency,
            timeout_seconds=args.timeout,
            include_development_features=args.include_development_features,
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
