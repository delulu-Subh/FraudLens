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

## Terminal B — run the web app

```powershell
fraudlens serve --host 127.0.0.1 --port 5000
```

Open `http://127.0.0.1:5000`. The `/api/health` endpoint reports whether a model bundle is present.

## Terminal C — generate live events

```powershell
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

A successful response returns the chosen model, raw model score, validation-score percentile, risk tier, threshold, and `case_created` flag. `model_score` is deliberately named a raw score: do not label it a fraud probability unless the model is calibrated and the calibration process has been validated.

### Read endpoints

- `GET /api/health`
- `GET /api/realtime/summary`
- `GET /api/realtime/events?after=0&limit=50`
- `GET /api/stream` (Server-Sent Events)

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

The current SSE implementation polls the SQLite event table from a single Flask app process. Model objects are cached in process and refreshed when the model file modification time changes. This is a local demonstration architecture, not a horizontally scalable stream processor. A production design needs a durable event broker, consumer groups, retry/backoff and dead-letter handling, backpressure, authentication and authorization, CSRF controls for browser state changes, rate limiting, schema versioning, Postgres with migrations, operational metrics, alerting, data minimization, and an independent security review. The app must not be exposed to the public internet or connected to production payment authorization.
