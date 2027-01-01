# FraudLens local real-time demo runbook

This runbook starts the local streaming simulator. It does not connect to a bank, merchant acquirer, card network, or payment gateway.

## Prerequisites

- Python 3.11–3.13.
- Dependencies installed with `python -m pip install -e ".[all]"`.
- A trained `artifacts/model_bundle.joblib` file.
- No cloud account, Redis instance, or paid service is required for the local simulation.

## Terminal A — prepare and train a demo model

```powershell
fraudlens demo-data --output data/raw/demo_transactions.csv --rows 12000 --fraud-rate 0.015
fraudlens train --data data/raw/demo_transactions.csv --target-column Class --output artifacts/model_bundle.joblib
```

The default training command fits all available baselines. For a faster experiment while changing the app, add `--skip-autoencoder`.

## Terminal B — set a machine token and run the web app

Generate a random development API token and set the same value in the producer and server terminals:

```powershell
$env:FRAUDLENS_API_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(48))"
fraudlens create-user --username admin --role security_admin
fraudlens serve --host 127.0.0.1 --port 5000
```

The account command prompts for a password and stores only a scrypt hash. Sign in at `http://127.0.0.1:5000/login`. The `/api/health` endpoint is a public liveness probe; `/api/ready` checks the database and model readiness.

## Terminal C — generate live events

Set the same API token in this terminal before running the simulator:

```powershell
$env:FRAUDLENS_API_TOKEN = "<copy the random token from Terminal B>"
fraudlens simulate --count 120 --interval 0.5 --anomaly-rate 0.08
```

- `--count 0` runs continuously until Ctrl+C.
- `--interval 0` sends events as quickly as possible; this is a stress exercise, not a throughput benchmark.
- `--anomaly-rate` controls the share of generated events with injected feature deviations. It is not the expected fraud prevalence and does not guarantee model detections.

The simulator samples from the saved model bundle's training background, adds small jitter, and sometimes modifies amount and selected numeric features. It does not send a fraud label to the model. It tags the event with a scenario string so the UI makes the synthetic origin visible.

## API contract

### `POST /api/transactions`

```json
{
  "transaction_id": "demo-000001",
  "source": "fraudlens-simulator",
  "scenario": "baseline_simulation",
  "features": {
    "Time": 172801,
    "Amount": 42.5,
    "V1": 0.12,
    "V2": -0.22
  }
}
```

The feature object above is abbreviated. Send every feature named by `bundle["feature_columns"]`. Values must be finite numeric values expressed in exactly the same units and transformations used in training. Transaction IDs are unique and restricted to a safe character set. Duplicate IDs return HTTP 409; invalid payloads return HTTP 400; a missing bundle returns HTTP 503.

A successful response returns the transaction reference, risk tier, and `case_created` flag. Raw scores, percentiles, model identity and thresholds are not exposed to the machine producer. They remain in the authenticated investigation workspace. A stored raw score is not a calibrated fraud probability.

### Read endpoints

- `GET /api/health` — public liveness only.
- `GET /api/ready` — readiness probe.
- `GET /api/realtime/summary` — authenticated user session required.
- `GET /api/realtime/events?after=0&limit=50` — authenticated user session required.
- `GET /api/stream` (Server-Sent Events) — authenticated user session required.

Only the liveness/readiness probes are public. `POST /api/transactions` requires `Authorization: Bearer <FRAUDLENS_API_TOKEN>`; the simulator reads that token from the environment. Browser state changes use CSRF tokens.

Each streamed event is persisted. LOW risk is recorded without opening a case. MEDIUM/HIGH risk creates a case and a `CASE_CREATED` audit event. Analysts can update the case status and notes in the dashboard. No payment action is taken.

## Expected local data flow

```text
simulator process
    -> POST /api/transactions
    -> feature-contract validation
    -> champion model inference
    -> transaction_events table
    -> risk tier routing
       -> LOW: event log only
       -> MEDIUM/HIGH: event log + investigation case
    -> GET /api/stream (SSE)
    -> live dashboard
```

## Troubleshooting

- `MODEL_NOT_READY`: train a model and ensure the path matches `FRAUDLENS_MODEL_BUNDLE`.
- Missing feature errors: compare the request's feature keys with `feature_columns` in the saved bundle. Do not add ad-hoc fields to the model feature set.
- `Could not reach FraudLens API`: make sure Terminal B is running and `--api-url` points to the correct host and port.
- Duplicate transaction reference: each `transaction_id` must be unique. The built-in simulator creates unique references.
- No HIGH alerts: the model may not consider injected deviations suspicious. Increase the demonstration anomaly rate or choose another trained model only after evaluating it; do not hardcode the expected outcome in the API.

## Limits and production gap

The local SSE implementation polls the configured database and remains a demonstration architecture, not a horizontally scalable stream processor. The security baseline adds local role-based accounts, CSRF, bearer-protected ingestion, Redis-backed production rate-limit configuration, upload bounds, security headers, generic errors, append-only audit triggers/hash chaining, and signed artifact verification before production deserialization. The Docker image uses Gunicorn and a non-root account.

Production configuration must set a random `FRAUDLENS_SECRET_KEY` (32+ characters), a random `FRAUDLENS_API_TOKEN` (32+ characters), a shared TLS Redis URI such as `rediss://redis-host:6379/0?ssl_cert_reqs=required` for `FRAUDLENS_RATE_LIMIT_STORAGE_URI`, `FRAUDLENS_ENV=production`, and `FRAUDLENS_MODEL_PUBLIC_KEY_FILE`. Generate an Ed25519 key pair offline, sign the trained bundle using `fraudlens sign-model --bundle <bundle> --private-key <private-key.pem>`, and deploy only the public key. The Flask development server refuses to start in production; use the Gunicorn WSGI entry point.

Remaining work includes OIDC/SSO and per-producer mTLS/credentials, trusted upstream feature generation, database migrations and least-privilege roles, independent audit replication, durable broker/worker processing, queue backpressure, load/recovery testing, privacy/retention workflows, and independent penetration testing. The app is not production approved and must not be exposed to public payment traffic.
