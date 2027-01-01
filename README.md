# FraudLens — Credit Card Fraud Detection & Investigation Platform

FraudLens is a portfolio-grade starter application for rare-event transaction monitoring. It trains supervised and anomaly-detection baselines, selects an operating threshold against explicit review costs, ranks incoming transactions, and gives investigators a queue in which to record review outcomes.

> **Important:** FraudLens remains a prototype/research platform, not a production payment-control product. The investigator workspace now has local accounts, role checks, CSRF protection and a machine bearer token for scoring ingestion; production startup also requires secrets, shared rate-limit storage and a signed model artifact. It still lacks OIDC/mTLS, trusted issuer-side feature generation, a durable broker, a production model registry, validated regulatory controls and real payment-network integration. Do not connect it to live cardholder data or use it to automatically decline transactions. Human review is required.

## 1. What the project demonstrates

- Rare-event modelling where the fraud class is a tiny fraction of observations.
- Logistic Regression, Random Forest, optional XGBoost, Isolation Forest, and a reconstruction-based MLP autoencoder.
- PR-AUC / average precision, precision, recall, F1, ROC-AUC, confusion counts, alert volume, and explicit false-positive / false-negative operating costs.
- Chronological train / validation / test splitting when a `Time` column is present. The validation partition selects the decision threshold; the test partition is reserved for final reporting.
- Transaction risk ranking and HIGH / MEDIUM / LOW work-queue bands.
- Optional SHAP-based local feature attributions.
- Population Stability Index (PSI) feature drift checks.
- Investigator status, analyst, notes, and append-only review-event history.

## 2. Dataset

The default benchmark is the [ULB / Worldline Credit Card Fraud Detection dataset on Kaggle](https://www.kaggle.com/datasets/mlg-ulb/creditcardfraud). It has 284,807 transactions and 492 frauds (about 0.172%). `V1`–`V28` are anonymized PCA components; `Time` and `Amount` are the other input features; `Class` is the target.

Download `creditcard.csv` from Kaggle and place it at `data/raw/creditcard.csv`. You can use the helper script after installing and configuring the Kaggle CLI:

```powershell
python -m pip install kaggle
.\scripts\download_kaggle.ps1
```

The repository does **not** bundle the benchmark data. Kaggle authentication and acceptance of the dataset's terms may be required.

The benchmark covers only two days and uses PCA-transformed features. It is useful for comparing rare-event methods, but it does not represent a live issuer's customer, merchant, device, authorization, or behavioural data. SHAP values on PCA components explain model behaviour in component space; they do not explain human-readable transaction causes. Do not claim otherwise in a portfolio presentation.

Suggested academic citation:

> Andrea Dal Pozzolo, Olivier Caelen, Reid A. Johnson, and Gianluca Bontempi. “Calibrating Probability with Undersampling for Unbalanced Classification.” IEEE Symposium Series on Computational Intelligence, 2015.

## 3. Setup (Windows PowerShell)

Python 3.11–3.13 is the intended range. From the project folder:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[all]"
Copy-Item .env.example .env
```

For a smaller install without SHAP and the Flask interface:

```powershell
pip install -e ".[xgboost,dev]"
```

## 4. First run without downloading a dataset

A synthetic dataset is included as a smoke-test generator. It is deliberately labelled synthetic and is not benchmark evidence.

```powershell
fraudlens demo-data --output data/raw/demo_transactions.csv --rows 12000 --fraud-rate 0.015
fraudlens train --data data/raw/demo_transactions.csv --output artifacts/model_bundle.joblib
fraudlens score --data data/raw/demo_transactions.csv --bundle artifacts/model_bundle.joblib --output reports/demo_scored.csv
```

The demo dataset contains a target column (`Class`). Scoring ignores the target column for model input and removes it from the scored output; production scoring files should be unlabeled.

## 5. Train on the public benchmark

```powershell
fraudlens train `
  --data data/raw/creditcard.csv `
  --target-column Class `
  --output artifacts/model_bundle.joblib `
  --false-positive-cost 5 `
  --false-negative-cost 500
```

Optional review-capacity constraint (maximum number of alerts allowed in the validation partition):

```powershell
fraudlens train --data data/raw/creditcard.csv --review-capacity 150
```

The cost values are **illustrative assumptions**, not measured bank economics. Run sensitivity experiments with multiple cost ratios and review capacities. The selected threshold is chosen on validation data and evaluated once on the held-out test period. Equal `Time` values are kept within a single partition. Do not tune the threshold on test results.

By default the pipeline trains Logistic Regression, Random Forest, XGBoost if installed, Isolation Forest, and an MLP reconstruction model trained on legitimate training rows only. Skip the autoencoder when testing faster baselines:

```powershell
fraudlens train --data data/raw/creditcard.csv --skip-autoencoder
```

Outputs:

- `artifacts/model_bundle.joblib` — models, feature contract, validation thresholds, reference score distributions, test scores, data hash, split windows, and metrics.
- `artifacts/training_report.json` — compact experiment result summary with library versions and split boundaries.

Create held-out test PR curves and a champion confusion matrix:

```powershell
fraudlens plot --bundle artifacts/model_bundle.joblib --output-dir reports
```

## 6. Score and rank transactions

The scoring file must contain all training feature columns, with compatible units and transformations. The target column is not required. During training on your own dataset, pass `--exclude-columns "transaction_id,chargeback_outcome,analyst_disposition"` for identifiers or any fields created after the transaction decision (for example, chargeback outcome, analyst disposition, or post-investigation reason). Known target aliases and common ID names are excluded automatically, but the project cannot infer every form of target leakage.

```powershell
fraudlens score --data data/raw/new_transactions.csv --bundle artifacts/model_bundle.joblib --output reports/scored_transactions.csv
```

Choose a specific model with `--model logistic_regression`, `--model random_forest`, `--model xgboost`, `--model isolation_forest`, or `--model mlp_autoencoder` (only models present in the bundle are selectable).

`model_score` is the estimator's raw score, not a calibrated fraud probability for all model families. `risk_percentile` is the score's empirical percentile against validation scores. HIGH is at or above the validation-optimized operating threshold; MEDIUM is at/above the 90th validation-score percentile but below the decision threshold; LOW is below that. These bands are for queue ordering, not fraud certainty.

## 7. Investigator interface

After installing the `web` extra and training a model:

```powershell
$env:FRAUDLENS_API_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(48))"
fraudlens create-user --username admin --role security_admin
fraudlens serve --host 127.0.0.1 --port 5000
```

Open `http://127.0.0.1:5000`. Upload a CSV with the trained feature columns. The application creates case records and allows an authenticated reviewer to set `NEW`, `IN_REVIEW`, `CONFIRMED_FRAUD`, `FALSE_POSITIVE`, or `ESCALATED` and record notes. The reviewer identity is taken from the signed-in account. Case changes create audit events.

The investigator UI now requires a local account. Create the first administrator interactively with `fraudlens create-user --username admin --role security_admin`; the CLI prompts for a password (minimum 14 characters) and stores a scrypt password hash. Browser POST operations use CSRF tokens. The machine scoring API requires `Authorization: Bearer <FRAUDLENS_API_TOKEN>`. The application has role checks, rate limits, bounded CSV row/column counts, rejects prohibited payment-authentication field names, retains only declared model features in batch case records, returns generic external errors, sets security headers and maintains a tamper-evident audit hash chain. Set `FRAUDLENS_API_TOKEN` before starting the app and simulator. Development generates an ephemeral session secret when `FRAUDLENS_SECRET_KEY` is blank.

Production model loading verifies a detached Ed25519 manifest and deserializes the exact byte buffer that was verified, preventing a path-swap race between verification and loading. Production startup fails closed unless a strong `FRAUDLENS_SECRET_KEY`, a strong `FRAUDLENS_API_TOKEN`, shared Redis-compatible `FRAUDLENS_RATE_LIMIT_STORAGE_URI`, and `FRAUDLENS_MODEL_PUBLIC_KEY_FILE` are configured. Sign a trained bundle with an offline Ed25519 private key using `fraudlens sign-model --bundle artifacts/model_bundle.joblib --private-key model_signing_private.pem`; deploy only the public key and signed manifest with the artifact. The Docker image runs Gunicorn as a non-root user. This is a first security baseline, not a substitute for OIDC/mTLS, external immutable audit storage, database migrations, privacy/retention controls or an independent penetration test. Do not expose the development server to the public internet.

## 8. Near-real-time transaction simulation

The repository now includes a local streaming path. It is **near-real-time simulation**, not a connection to a payment network or a bank authorization system. A simulator sends one JSON transaction at a time to Flask; the API validates the saved feature contract, scores the transaction with the saved champion, persists an event, and creates an investigation case for MEDIUM/HIGH risk. LOW-risk events are retained in the event log but do not open cases. Server-Sent Events (SSE) update the browser dashboard and counters.

Start with a trained model bundle. The following uses synthetic data so the full workflow can be demonstrated without cardholder data:

```powershell
fraudlens demo-data --output data/raw/demo_transactions.csv --rows 12000 --fraud-rate 0.015
fraudlens train --data data/raw/demo_transactions.csv --target-column Class --output artifacts/model_bundle.joblib
```

Terminal 1 — start the local dashboard and API (use the same API token generated above):

```powershell
$env:FRAUDLENS_API_TOKEN = "<copy the random token from section 7>"
fraudlens serve --host 127.0.0.1 --port 5000
```

Terminal 2 — stream 120 transactions at half-second intervals:

```powershell
fraudlens simulate --bundle artifacts/model_bundle.joblib --api-url http://127.0.0.1:5000 --count 120 --interval 0.5 --anomaly-rate 0.08
```

Set `--count 0` to stream until Ctrl+C. Set the same random `FRAUDLENS_API_TOKEN` in this terminal as the server terminal. The simulator sends it as a bearer token. The simulator samples from the model bundle's training background and sometimes injects artificial feature anomalies. This scenario label is metadata for the demo; it is not passed into the model as a feature and does not guarantee the model will flag the event. The simulator is not a realistic card-network simulator.

### Streaming API

- `GET /api/health` — public liveness probe only.
- `GET /api/ready` — database and model readiness (returns only ready/not_ready).
- `POST /api/transactions` — score one transaction. JSON shape:

```json
{
  "transaction_id": "demo-000001",
  "source": "demo-pos-terminal",
  "scenario": "baseline_simulation",
  "features": {
    "Time": 172801,
    "Amount": 42.50,
    "V1": 0.12
  }
}
```

The `features` object must contain every feature in the trained bundle, with the same units and transformations used during training. The example is abbreviated; use the full feature set from the selected model. The external response intentionally contains only the transaction reference, risk tier, and whether a case was opened. Raw scores, percentiles and thresholds are not returned to the producer. A raw score is **not necessarily a calibrated fraud probability**, especially for anomaly-detection models.
- `GET /api/realtime/summary` — authenticated workspace summary.
- `GET /api/realtime/events?after=0&limit=50` — authenticated event list.
- `GET /api/stream` — authenticated Server-Sent Events for browser updates.

Only `/api/health` and `/api/ready` are unauthenticated probes. Scoring POSTs require the machine bearer token; dashboard, case, summary, event and SSE routes require an authenticated user session.

The local implementation polls SQLite for new events and is intended for a single-process demonstration. It is not a durable distributed message broker and should not be horizontally scaled as-is. A shared or production architecture needs a broker (for example Redis Streams or Kafka), a worker/consumer group, retry and dead-letter semantics, idempotency controls, authentication, authorization, CSRF protection for browser workflows, observability, database migrations, and security review. The API does not approve, decline, hold, or block payments. All flagged events go to human review.

For the complete local API contract, start-up sequence, troubleshooting, and production gap, see [`docs/REALTIME_RUNBOOK.md`](docs/REALTIME_RUNBOOK.md).

## 9. Drift monitoring

PSI compares a reference feature distribution with a current batch:

```powershell
fraudlens drift --reference data/raw/reference_transactions.csv --current data/raw/current_transactions.csv --bundle artifacts/model_bundle.joblib --output reports/drift_report.csv
```

Heuristic interpretation used here: PSI below 0.10 = stable; 0.10–0.25 = watch; 0.25 or above = drift. These are alerting conventions, not universal statistical laws. PSI is a univariate covariate-shift indicator: it does not prove performance degradation or detect all forms of concept drift. Monitor label delay, precision/recall once labels mature, calibration, approval/decline rates, alert volume, and investigator outcomes alongside it.

## 10. SHAP explanations

SHAP is an optional dependency. Use the package API from a Python session:

```python
import pandas as pd
from fraudlens.scoring import load_bundle
from fraudlens.explain import explain_with_shap

bundle = load_bundle("artifacts/model_bundle.joblib")
model_name = bundle["champion"]
model = bundle["models"][model_name]
X = pd.read_csv("data/raw/transactions_to_explain.csv")[bundle["feature_columns"]].head(20)
explanations = explain_with_shap(model, model_name, X, background=bundle.get("background_features"))
print(explanations.head(30))
```

For the PCA benchmark, component-level SHAP values are not business narratives. A production explanation layer requires meaningful input features, feature lineage, stability checks, and validation by fraud investigators. SHAP is model attribution, not causal evidence.

## 11. Tests and code quality

```powershell
pytest
ruff check src tests
```

## 12. Repository map

```text
fraudlens/
├── artifacts/                 # generated model bundle and report (ignored by Git)
├── data/                      # raw / processed data (ignored by Git)
├── docs/                      # architecture, evaluation protocol, roadmap
├── reports/                   # generated scoring and drift reports (ignored by Git)
├── src/fraudlens/
│   ├── data/                  # input schema, loading, splitting
│   ├── models/                # model factory and training
│   ├── web/                   # Flask dashboard, REST API, SSE stream
│   ├── cli.py                 # demo-data / train / score / drift / serve / simulate
│   ├── realtime.py            # event validation and single-transaction scoring
│   ├── simulator.py           # synthetic event producer
│   ├── drift.py               # PSI
│   ├── explain.py             # optional SHAP integration
│   ├── metrics.py             # PR metrics and cost threshold selection
│   ├── scoring.py             # batch risk scoring and ranking
│   └── storage.py             # transaction event, case and audit persistence
└── tests/
```

## 13. What is not implemented yet

This codebase includes a local near-real-time simulation, not a production streaming platform. The next milestones are listed in [`docs/ROADMAP.md`](docs/ROADMAP.md). It does not yet include OIDC/mTLS, per-producer credential lifecycle and tenant isolation, trusted upstream feature generation, external immutable audit storage, a distributed broker/worker pipeline, production model registry/approval and rollback, calibrated probabilities, delayed-label performance monitoring, investigator feedback retraining, or full rolling-window backtesting.
