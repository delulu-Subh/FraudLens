# FraudLens load testing and latency measurement

The repository includes a dependency-free concurrent HTTP load-test client. It records completed-request throughput, success/failure counts, nearest-rank p50/p95/p99 response latency and, optionally, pacing schedule lag for the authenticated POST /api/transactions endpoint. The scheduler bounds submitted-but-unfinished requests and deliberately does not retry failed requests, so retry storms do not distort the measurements.

Without `--target-rps`, the harness runs continuously using a closed-loop concurrency limit. With `--target-rps`, it paces request submissions toward a target request-start rate. `--max-in-flight` bounds active plus queued work (default: twice the concurrency). When that bound is reached, the scheduler applies backpressure and does not emit catch-up bursts. The `schedule_lag_ms` report shows how late workers start relative to their planned pacing slots. A rising schedule lag means the client or service cannot sustain the requested rate; it is not evidence that the target rate was achieved.

## Run a local synthetic benchmark

Start a local FraudLens instance with a trained development bundle, create a producer credential, and set the development token only in the load-test terminal:

~~~powershell
fraudlens serve --host 127.0.0.1 --port 5000
~~~

Create a JSON payload file such as reports/loadtest-payload.json. Include the model's exact schema_version; for the local PCA simulator, include every feature column expected by the bundle:

~~~json
{
  "schema_version": "legacy-pca-v1",
  "features": {
    "Time": 172801,
    "Amount": 42.50,
    "V1": 0.12
  },
  "scenario": "synthetic-load-test"
}
~~~

This example is abbreviated: add every required feature from your trained model bundle. Use the anonymized benchmark or synthetic data only. Never put PAN, CVV/CVC, PIN, track data, credentials or live customer information in the payload.

Run the harness:

~~~powershell
$env:FRAUDLENS_PRODUCER_TOKEN = "<development producer token>"
python scripts/load_test.py --base-url http://127.0.0.1:5000 --payload reports/loadtest-payload.json --requests 5000 --concurrency 50 --include-development-features --output reports/loadtest-results.json
~~~

The development-feature flag is required for the local PCA-vector simulator. Never use it against production. The harness sends no facts field and omits any features in the payload by default. Without the flag, the server-side trusted feature provider must resolve features independently; this is the appropriate contract test for a separately configured issuer/processor sandbox adapter.

For a paced run, add a target rate and an explicit in-flight bound:

~~~powershell
python scripts/load_test.py --base-url http://127.0.0.1:5000 --payload reports/loadtest-payload.json --requests 5000 --concurrency 50 --target-rps 100 --max-in-flight 100 --include-development-features --output reports/loadtest-paced.json
~~~

The target is a requested pacing rate, not a guaranteed arrival rate or capacity claim. Compare \`target_requests_per_second\`, achieved \`throughput_requests_per_second\`, \`schedule_lag_ms\`, response latency and errors. If the client reaches its in-flight bound, it applies backpressure rather than producing a catch-up burst.

## Measure a staging path using production OAuth2

For a production-like staging service, do not set the long-lived producer client secret as a bearer token. The load harness can exchange it for a short-lived access token and refresh that token automatically as the run progresses:

~~~powershell
$env:FRAUDLENS_PRODUCER_CLIENT_ID = "<producer public ID>"
$env:FRAUDLENS_PRODUCER_CLIENT_SECRET = "<one-time producer client secret>"
python scripts/load_test.py --base-url https://fraudlens-staging.example --payload reports/loadtest-payload.json --requests 5000 --concurrency 50 --output reports/staging-loadtest.json
~~~

The harness calls POST /oauth/token using HTTP Basic authentication, the client_credentials grant and the transactions:write scope. Token responses are cached under a thread lock and refreshed before expiry. Client credentials are exchanged only over HTTPS; HTTP is permitted only for loopback local testing. Alternatively, provide an already-issued bearer token in FRAUDLENS_PRODUCER_ACCESS_TOKEN. Never set the client secret in FRAUDLENS_PRODUCER_TOKEN and never commit it to .env or source control.

## Measure a staging feature-provider path

Use a dedicated staging tenant, an OAuth2 producer client credential, a staging model bundle and synthetic upstream records. Configure the staging feature-provider adapter to map each generated transaction ID to a synthetic canonical transaction record. Run without --include-development-features so the client cannot supply the feature vector.

Increase concurrency in controlled steps, for example 1, 5, 10, 25, 50 and 100. Repeat each run at least three times after a warm-up run and preserve the JSON reports. Record application version, model bundle/schema version, database instance size, Redis configuration, worker count, test duration, event volume and concurrency alongside every report.

## Interpreting results

- p50 is the median request latency.
- p95 / p99 expose the slower tail of request latency and should be considered alongside error rates.
- Throughput is completed HTTP attempts per second, not payment-network authorization capacity.
- In paced mode, schedule lag is the delay between a request's intended submission slot and worker start. It is distinct from HTTP response latency.
- A target rate is an offered pacing objective. Backpressure, schedule lag, HTTP errors and achieved throughput must be interpreted together.
- Failed requests include non-2xx responses and network/timeout errors. Resolve failures before treating latency numbers as valid.
- Compare repeated runs and concurrency levels; do not select an operating point from one short run.

No benchmark result is committed as a production SLO. The local PCA simulation does not measure issuer/processor source latency, production feature-store contention, broker delivery or a live payment authorization path. An independent performance/load test and recovery exercise are still required before any production claim.
