# FraudLens — Financial Crime Intelligence & Investigation Platform

FraudLens is an AI-assisted financial-crime intelligence prototype. It combines transaction-level fraud models with graph-aware behavioural screening to help authorised analysts examine suspicious transaction networks, rapid fund dispersal, unusual counterparty activity, short circular flows and other evidence-linked indicators. It is designed as an investigator-facing decision-support workspace—not merely a transaction classifier or analytics dashboard.

> **Important:** FraudLens remains a prototype/research platform, not a production payment-control product. The repository includes tenant-scoped PostgreSQL RLS, a transactional outbox/Redis Streams publisher, consumer groups with database idempotency receipts and DLQ handling, OIDC investigator SSO, OAuth2 client-credentials producer access tokens, and a generic mTLS + Ed25519-signed issuer REST adapter. These are integration primitives, not evidence of a live issuer connection or production certification. A real issuer sandbox, a concrete downstream business handler, deployment credentials, independent security testing, disaster-recovery exercises and regulatory controls remain outstanding. Do not connect it to live cardholder data or automatically decline transactions. Human review is required.

## Financial-crime intelligence workspace

The first graph-aware investigation slice is available at `/intelligence` in development/testing. It builds a directed account graph and combines percentile ranks from Isolation Forest and Local Outlier Factor; install the optional `anomaly` extra to add HBOS and ECOD. The ensemble remains an exploratory rank, not a fraud probability.

Generate synthetic data with seeded rapid-dispersal and circular-flow patterns:

```powershell
fraudlens intelligence-demo-data --output data/raw/financial_flows_demo.csv --rows 1200 --random-seed 42
```

Run the investigation and write a JSON report:

```powershell
fraudlens investigate --data data/raw/financial_flows_demo.csv --output reports/financial_crime_intelligence.json
```

Install additional supervised and unsupervised model families:

```powershell
pip install -e ".[boosting,imbalanced,anomaly]"
```

List the candidate inventory and optional dependency availability:

```powershell
fraudlens models
```

The intelligence workspace screens rapid fund dispersal, high counterparty fan-out, unusual velocity, short chronological cycles, declared shared-entity links and cross-border context. Saved investigations now persist the report and finding evidence under tenant isolation; analyst dispositions and rationale are recorded in an append-only, per-investigation hash chain. The original uploaded CSV is not retained, and production CSV import remains disabled. An amount-proximity screen is disabled unless an organisation explicitly supplies its own review amount; this is not a statutory threshold. See [Financial Crime Intelligence](docs/FINANCIAL_CRIME_INTELLIGENCE.md) for the data contract, methodology and limitations.

## 1. What the project demonstrates

- Rare-event modelling where the fraud class is a tiny fraction of observations.
- Logistic Regression, SGD-logistic, Linear SVM, Gaussian Naive Bayes, Random Forest, Extra Trees, histogram gradient boosting, optional XGBoost / LightGBM / CatBoost / Balanced Random Forest, Isolation Forest, optional HBOS / ECOD and a reconstruction-based MLP autoencoder.
- PR-AUC / average precision, precision, recall, F1, ROC-AUC, confusion counts, alert volume, and explicit false-positive / false-negative operating costs.
- Leakage-aware chronological train / calibration / validation / test splitting when a `Time` column is present. A dedicated calibration partition fits sigmoid probability mappings; validation selects the decision threshold; the final test partition is reserved for one-time reporting.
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
  --false-negative-cost 500 `
  --feature-schema-version legacy-pca-v1 `
  --random-seed 42 `
  --bootstrap-replicates 200
```

Optional review-capacity constraint (maximum number of alerts allowed in the validation partition):

```powershell
fraudlens train --data data/raw/creditcard.csv --review-capacity 150
```

The cost values are **illustrative assumptions**, not measured bank economics. Run sensitivity experiments with multiple cost ratios and review capacities. The default chronological split uses 50% training, 10% calibration, 20% validation and 20% final test data. Equal `Time` values stay within one partition. Each model is fitted only on training rows; a Platt-style sigmoid calibrator is fitted on the separate calibration partition without class reweighting; the operating threshold is selected on validation probabilities; and the final test period is evaluated once. Do not tune the threshold or calibrator on test results. Datasets with very few fraud events may not contain both classes in every period and will be rejected rather than silently falling back to a random split.

By default the pipeline evaluates Logistic Regression, SGD-logistic, Linear SVM, Gaussian Naive Bayes, Random Forest, Extra Trees, histogram gradient boosting, any installed optional XGBoost / LightGBM / CatBoost / Balanced Random Forest models, Isolation Forest, and an MLP reconstruction model trained on legitimate training rows only. Every supervised candidate uses the same train/calibration/validation/test partitions; each gets a separate sigmoid calibrator, its own validation-selected operating threshold, and one final held-out test evaluation. The training report contains a validation-only leaderboard ranked by configured operating cost, then validation average precision. The final test metrics are reported for comparison but never select the champion. Skip the autoencoder when testing faster baselines:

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

Training is reproducible with `--random-seed` and `--bootstrap-replicates`. The default 200-replicate stratified row bootstrap produces 95% percentile intervals for average precision, operating precision/recall, estimated cost and top-1% capture. The training report also includes held-out Brier score, log loss, expected/max calibration error and reliability bins for each calibrated model. It conditions on observed class counts and does not account for temporal or card/customer dependence.

When a stable entity key is available, add `--entity-column account_id` to use a whole-entity cluster bootstrap for the final test intervals. The identifier is carried through splitting as metadata and excluded from all model features. The bootstrap resamples entities within negative-only, positive-only and mixed-label strata, and the training manifest records the stratum counts and resampling unit. For a stronger leakage control, add `--entity-disjoint` to assign each entity to exactly one chronological partition and purge entities that cross a partition boundary. The resulting row/entity purge counts are recorded in the manifest; retained partition proportions may differ from their targets and must be inspected. This still does not account for temporal dependence between different entities or replace longer-period external validation. See [the evaluation protocol](docs/EVALUATION_PROTOCOL.md).

Additional training outputs:

- `artifacts/training_manifest.json` — run ID, source-file SHA-256 when training from a file, canonical dataset hash, class counts, feature contract/schema version, split boundaries, estimator parameters, package versions, random seed, cost assumptions and bootstrap settings.
- `artifacts/training_report.json` — model metrics and confidence intervals, thresholds and validation operating costs.

### Walk-forward backtesting

Use expanding chronological windows to test stability across future periods. Each fold fits on historical rows, selects its threshold on the later validation window, and reports metrics on a still-later test window. Timestamp groups are kept intact. There is no random-split fallback for this command.

```powershell
fraudlens backtest --data data/raw/creditcard.csv --target-column Class --folds 3 --min-train-fraction 0.50 --models logistic_regression,random_forest,extra_trees,hist_gradient_boosting --random-seed 42
fraudlens backtest --data data/raw/transactions.csv --target-column is_fraud --entity-column account_id --entity-disjoint
```

The default walk-forward candidate set is Logistic Regression, Random Forest, Extra Trees and histogram gradient boosting. The `--models` argument also accepts `sgd_logistic`, `linear_svc`, `gaussian_nb`, and optional `xgboost`, `lightgbm`, `catboost`, or `balanced_random_forest` when the corresponding extra is installed. Use `--entity-disjoint` for the stricter per-fold mode: entities whose observed timestamp history crosses training, calibration, validation or test boundaries are purged from that fold, and report metadata records retained/purged rows and entities plus zero-overlap checks. This can sharply reduce usable data or make a fold fail class-support checks; compare its retained counts with the default chronological mode. The command writes `reports/walk_forward_backtest.json` with fold windows, class counts, validation ranks, held-out metrics and a cost-sensitivity report; `reports/walk_forward_backtest_summary.csv` contains the main operating-cost summary; and `reports/walk_forward_backtest_cost_sensitivity.csv` contains per-ratio model stability and test-reporting summaries. By default, cost sensitivity evaluates false-negative/false-positive cost ratios of 10:1, 50:1, 100:1 and 500:1. Override them with `--cost-sensitivity-ratios 5,25,100`. Sensitivity runs reuse the same fitted fold models and calibrated validation/test scores; each ratio gets its own validation-selected threshold, and test outcomes never determine its ranking. Add `--include-isolation-forest` to evaluate the anomaly baseline. Unknown or unavailable model names are rejected rather than silently skipped.

Walk-forward folds are dependent because later training windows include earlier history; their standard deviation is a stability diagnostic, not an independent-sample confidence interval. The public ULB/Kaggle benchmark spans only about two days, so it cannot establish long-term generalization. Row-bootstrap intervals likewise do not model temporal or entity dependence. See [`docs/EVALUATION_PROTOCOL.md`](docs/EVALUATION_PROTOCOL.md). Walk-forward JSON also includes per-fold validation ranks and a cross-fold validation-only stability leaderboard; held-out test metrics never determine that ranking. See [`docs/WALK_FORWARD_BACKTESTING.md`](docs/WALK_FORWARD_BACKTESTING.md) for the ranking rule and interpretation limits. The backtest also reports a moving-block bootstrap over contiguous timestamp groups (default 200 replicates; automatic block length is the ceiling of the cube root of distinct timestamps). Choose a fixed block length in timestamp groups with `--time-block-size`. When a stable entity ID is available, add `--entity-column account_id` for a separate whole-entity cluster bootstrap; the ID is excluded from model features. Both intervals are conditional on each fold's fixed model and validation threshold; the time-block and entity-cluster estimates are separate marginal diagnostics, not a joint correction. See [`docs/WALK_FORWARD_BACKTESTING.md`](docs/WALK_FORWARD_BACKTESTING.md) for support checks and limitations.

## 6. Score and rank transactions

The scoring file must contain all training feature columns, with compatible units and transformations. The target column is not required. During training on your own dataset, pass `--exclude-columns "transaction_id,chargeback_outcome,analyst_disposition"` for identifiers or any fields created after the transaction decision (for example, chargeback outcome, analyst disposition, or post-investigation reason). Known target aliases and common ID names are excluded automatically, but the project cannot infer every form of target leakage.

```powershell
fraudlens score --data data/raw/new_transactions.csv --bundle artifacts/model_bundle.joblib --output reports/scored_transactions.csv
```

Choose a specific model with `--model logistic_regression`, `--model random_forest`, `--model xgboost`, `--model isolation_forest`, or `--model mlp_autoencoder` (only models present in the bundle are selectable).

For new training bundles, `model_score` and `fraud_probability` are sigmoid-calibrated fraud-risk estimates fitted on the dedicated calibration partition; `raw_model_score` preserves the estimator's original score for audit. Legacy bundles without a calibrator retain their uncalibrated `model_score` and are labelled `uncalibrated_model_score`. `risk_percentile` is the score's empirical percentile against calibrated validation scores. HIGH is at or above the validation-optimized operating threshold; MEDIUM is at/above the 90th validation-score percentile but below the decision threshold; LOW is below that. These bands are for queue ordering, not fraud certainty.

### Adversarial robustness stress evaluation

Run controlled synthetic perturbation diagnostics on a separate labelled holdout dataset. The model, calibration and operating threshold are frozen; the report compares score drift, rank correlation, decision flips, recall and operating-cost changes:

```powershell
fraudlens robustness --data data/evaluation/holdout.csv --bundle artifacts/model_bundle.joblib --target-column Class --random-seed 42
fraudlens robustness --data data/evaluation/holdout.csv --bundle artifacts/model_bundle.joblib --evasion-budget-iqr 0.05 --max-evasion-rows 1000 --max-evasion-features 10 --evasion-passes 2
```

The audit tests small IQR-scaled feature noise, training-reference tail clipping, independent feature permutation and per-feature median ablation. It also performs a bounded score-query coordinate search on baseline-alerted holdout rows to estimate whether small feature-space changes can suppress alerts; the output separates fraud alert evasion from legitimate alert suppression. Labels are held fixed for sensitivity analysis; transformations are not claimed to preserve the real transaction meaning. Supply a genuinely separate holdout and independently verify its row lineage. The report does not prove adversarial robustness or authorize automated declines. See [the robustness evaluation protocol](docs/ADVERSARIAL_ROBUSTNESS.md).

## 7. Signed model governance

The model registry is global to the serving environment because the application currently serves one configured model across all tenants. It stores content-addressed, immutable copies of signed model bundles under `artifacts/registry/<sha256>/`. Registration verifies the detached Ed25519 manifest before deserializing the bundle and requires a reproducible training manifest.

Because the active bundle is shared across tenants, governance is restricted to explicit platform roles rather than tenant-level ML or security administrators. Create a trusted platform operator with `fraudlens create-user --role platform_ml_engineer` to register signed candidates. A separate `platform_security_admin` must approve or reject candidates and promote or roll back deployments. These platform roles have cross-tenant model-governance authority and must be assigned only by a trusted deployment administrator. Only approved candidates can be promoted. A rollback can target only an approved version previously deployed in that same environment, and it requires a different active predecessor. The first model in an environment uses a one-time bootstrap event backed by signed held-out average precision, ROC-AUC, Brier score and log loss. Both bootstrap metrics and environment-scoped rollback history are checked by database triggers, not only by service code. Promotion updates the active model pointer in PostgreSQL; web workers resolve that pointer and reload the new signed artifact when the pointer or artifact changes. Each registration, approval, rejection, promotion and rollback is written to an append-only hash-chained governance history.

The deployment tables are global rather than tenant-scoped because the current serving architecture uses one shared champion bundle. The artifact directory must be durable and shared by every web worker. Do not use ephemeral container-local storage for a production registry. The governance APIs are `GET /api/models`, `POST /api/models/register`, `POST /api/models/{version}/approve`, `POST /api/models/{version}/reject`, `POST /api/models/{version}/evaluation/evidence`, `POST /api/models/{version}/promote` and `POST /api/models/rollback`. Registration requires the signed bundle and detached manifest as multipart fields named `bundle` and `manifest`; the rationale is mandatory.

Promotion is gated in both the service layer and database triggers, including direct-SQL guards in PostgreSQL and the SQLite startup initializer. Every later promotion requires a server-computed shadow evaluation tied to the exact current champion and challenger, with at least 500 matured adjudicated labels, at least 25 examples in each class, at least 95% paired coverage, calibrated probabilities, average-precision non-inferiority (delta at least -0.01) and no more than 0.005 Brier-score regression. Eligible evidence is an immutable, hash-chained event that expires after 14 days; only a platform ML engineer can record it and a different platform security administrator can promote. There is no automatic promotion. Capture evidence with `POST /api/models/{version}/evaluation/evidence` after reviewing `GET /api/models/evaluation`.

The event hash chain is tamper-evident, not externally immutable. Production still needs independent audit replication, key-rotation procedures, storage backup/restore evidence and formal model-risk approval.

## 8. Investigator workspace, producer credentials and tenants

The investigator UI requires a local account. Existing records are assigned to the default tenant when the database is upgraded. Create an administrator in that workspace:

~~~powershell
fraudlens create-user --username admin --role security_admin
fraudlens serve --host 127.0.0.1 --port 5000
~~~

The account command prompts for a password (minimum 14 characters) and stores a scrypt password hash. Sign in at http://127.0.0.1:5000/login. Browser state changes are CSRF-protected; the reviewer identity is taken from the signed-in account.

To create a separate workspace and investigator:

~~~powershell
fraudlens create-tenant --slug issuer-demo --name "Issuer Demo"
fraudlens create-user --username issuer-admin --role security_admin --tenant issuer-demo
~~~

Transaction producers use independent credentials rather than a single shared application secret. Create one for the tenant:

~~~powershell
fraudlens create-producer --tenant issuer-demo --name "sandbox-terminal-01"
~~~

The CLI prints the high-entropy producer client secret once. Only its SHA-256 digest is stored in FraudLens. In production, the client secret is used with HTTP Basic authentication at `/oauth/token` to obtain a 15-minute scoped access token; the long-lived client secret is not accepted by `/api/transactions`. In local development, the simulator still uses `FRAUDLENS_PRODUCER_TOKEN` directly. Store the client secret in a secret manager and revoke it immediately with:

~~~powershell
fraudlens revoke-producer --public-id <public-id-from-create-producer>
~~~

The authenticated producer identity—not a tenant identifier submitted by the caller—determines the tenant and producer IDs attached to every transaction. Event IDs are namespaced by tenant and producer, so two producers can independently submit the same external transaction ID. Rate limits are keyed to the authenticated producer. Case lists, case views, review mutations, event summaries and operational queue summaries are scoped to the signed-in user's tenant. Local development uses SSE; production uses bounded five-second polling so persistent browser connections cannot exhaust the threaded web workers.

For production investigator SSO, configure an OIDC provider and pre-link each existing local account to its exact issuer and `sub` claim. Once OIDC is enabled, local-password sign-in is disabled. Example provisioning:

~~~powershell
fraudlens link-oidc-user --username issuer-admin --issuer https://identity.example/tenant/v2.0 --subject <immutable-oidc-subject>
~~~

The issuer value must exactly match `FRAUDLENS_OIDC_ISSUER`. FraudLens does not auto-provision accounts from email claims.

## 8. Near-real-time transaction simulation

FraudLens includes a near-real-time local simulation. It is not a connection to a payment network, issuer processor or authorization system. The simulator sends one JSON transaction at a time; the API authenticates the producer, validates the event envelope, obtains model features from a feature-provider adapter, scores the event, persists it and opens a human-review case for MEDIUM/HIGH risk. LOW-risk events are retained without creating a case.

Train a model with an explicit feature-schema version. The default legacy-pca-v1 version is for the anonymized benchmark and development simulator:

~~~powershell
fraudlens demo-data --output data/raw/demo_transactions.csv --rows 12000 --fraud-rate 0.015
fraudlens train --data data/raw/demo_transactions.csv --target-column Class --feature-schema-version legacy-pca-v1 --output artifacts/model_bundle.joblib
~~~

Create a local producer credential for the default tenant:

~~~powershell
fraudlens create-producer --tenant default --name "local-simulator"
~~~

Copy the one-time token to Terminal C. Start the dashboard in Terminal B:

~~~powershell
fraudlens serve --host 127.0.0.1 --port 5000
~~~

In Terminal C, set the producer token and start the simulator:

~~~powershell
$env:FRAUDLENS_PRODUCER_TOKEN = "<paste the one-time producer token>"
fraudlens simulate --bundle artifacts/model_bundle.joblib --api-url http://127.0.0.1:5000 --count 120 --interval 0.5 --anomaly-rate 0.08
~~~

Use --count 0 for continuous simulation. The simulator labels its artificial anomaly scenario for the dashboard; that label is not passed to the model as a feature and does not guarantee detection. The PCA feature-vector adapter is explicitly development-only.

### Transaction envelope

The local development simulator sends:

~~~json
{
  "transaction_id": "demo-000001",
  "event_time": "2027-01-01T10:15:00+00:00",
  "schema_version": "legacy-pca-v1",
  "features": {
    "Time": 172801,
    "Amount": 42.50,
    "V1": 0.12
  },
  "scenario": "baseline_simulation"
}
~~~

The example feature set is abbreviated. In development, features must contain every feature in the trained bundle. This path exists to support the anonymized PCA benchmark; **production rejects caller-supplied model feature vectors**.

Production producers submit transaction facts instead:

~~~json
{
  "transaction_id": "issuer-event-000001",
  "event_time": "2027-01-01T10:15:00+00:00",
  "schema_version": "issuer-v1"
}
~~~

A configured `FRAUDLENS_FEATURE_PROVIDER=module:factory` adapter receives the authenticated tenant/producer identity, transaction reference, event time and schema version. Production rejects producer-supplied facts and feature vectors. This repository includes a generic `SignedIssuerRestFeatureProvider` for HTTPS+mTLS retrieval, Ed25519 response-signature verification, exact feature mapping, source freshness/identity checks and signed provenance persistence. It is not connected to a named issuer or processor; the operator must implement the documented endpoint/signing contract in a real issuer sandbox and validate field semantics, lineage, availability and training-serving parity.

The event store retains producer event time and schema version separately from server receive time. The schema version must match the version embedded in the trained model bundle.

### Signed issuer REST adapter contract

Set `FRAUDLENS_FEATURE_PROVIDER=fraudlens.feature_provider:create_issuer_feature_provider` to use the bundled generic adapter. Configure `FRAUDLENS_ISSUER_API_BASE_URL` (HTTPS), `FRAUDLENS_ISSUER_API_TOKEN` (service credential), `FRAUDLENS_ISSUER_SOURCE_SYSTEM`, `FRAUDLENS_ISSUER_RESPONSE_PUBLIC_KEY_FILE` (Ed25519 PEM public key), `FRAUDLENS_ISSUER_RESPONSE_KEY_ID`, `FRAUDLENS_ISSUER_CLIENT_CERT_FILE`, `FRAUDLENS_ISSUER_CLIENT_KEY_FILE`, `FRAUDLENS_ISSUER_CA_FILE` and `FRAUDLENS_ISSUER_FEATURE_MAP_JSON`. The feature map is a JSON object from model feature names to safe dotted paths beneath `facts`, for example:

~~~json
{"Amount":"facts.amount","MCC":"facts.merchant_category_code","hour":"facts.local_hour"}
~~~

For each request the adapter calls:

~~~text
GET /v1/tenants/{tenant_id}/producers/{producer_id}/transactions/{transaction_id}?event_time=...&schema_version=...
Authorization: Bearer <issuer-service-token>
Client TLS certificate: FRAUDLENS_ISSUER_CLIENT_CERT_FILE
Server CA: FRAUDLENS_ISSUER_CA_FILE
~~~

The issuer must return HTTP 200 and a JSON envelope containing `key_id`, `source_system`, `record_id`, `record_version`, `tenant_id`, `producer_id`, `transaction_id`, `event_time`, `schema_version`, `signed_at`, `facts` and `signature`. The Ed25519 signature is Base64 over UTF-8 canonical JSON of every envelope field except `signature`, serialized with sorted keys, compact separators, UTF-8 characters preserved and non-finite JSON numbers prohibited. The configured key ID and public key must match the signing key. The adapter rejects redirects, responses larger than 1 MiB, mismatched tenant/producer/transaction/schema/event time, stale or future signatures, duplicate JSON keys, non-numeric/non-finite mapped values and prohibited payment-authentication fields. A verified source record ID/version/key ID and signature-verification flag are persisted with the scored event and outbox notification; a unique database index prevents replay of the same source record for the same tenant/producer.

This is a provider contract, not a mock of a bank API. A real issuer must implement the route, protect the service credential, issue a client certificate, sign responses and publish its signing public key through a trusted channel. Do not reuse model-training benchmark fields as a claim about issuer data.

For partner onboarding, see [the OpenAPI contract](docs/contracts/issuer-feature-provider.openapi.yaml) and [issuer sandbox integration guide](docs/ISSUER_SANDBOX_INTEGRATION.md). Before enabling ingestion, run the read-only `fraudlens issuer-smoke-test` against a synthetic sandbox transaction. The command requires the requested schema version to exactly match the version embedded in the model bundle and reports no raw feature values.

### Streaming API

- GET /api/health — public liveness probe.
- GET /api/ready — database and model readiness.
- POST /api/transactions — authenticated producer ingestion.
- POST /oauth/token — OAuth2 client-credentials exchange for a scoped 15-minute producer access token.
- POST /oauth/revoke — authenticated revocation of a producer access token.
- GET /api/realtime/summary — authenticated, tenant-scoped workspace summary.
- GET /api/realtime/events?after=0&limit=50 — authenticated, tenant-scoped event list.
- GET /api/stream — authenticated, tenant-scoped Server-Sent Events in development/testing only; production returns `503 STREAM_TRANSPORT_DISABLED` and the dashboard uses bounded polling.
- GET /api/ops/summary — security-admin-only tenant outbox health plus shared-broker health, including pending-age samples (messages idle at least five minutes, sample capped at 100 per consumer group) and explicit alert codes for backlog saturation, dead rows, broker unavailability, DLQ growth and stalled consumers. Shared-broker metrics are global aggregates, not tenant-attributed.

The ingestion response contains only the producer's transaction ID, risk tier and case-created flag; it omits raw score, percentile, model identity and threshold. A model score is not necessarily a calibrated probability. The API does not approve, decline, hold or block payments. Human review is required.

### Production configuration requirements

Production mode rejects SQLite and requires PostgreSQL, TLS-protected Redis rate-limit storage, an Ed25519 model verification key, a strong Flask secret, and an installed trusted feature-provider adapter. Example environment values:

~~~text
FRAUDLENS_ENV=production
FRAUDLENS_SECRET_KEY=<random secret, 32+ characters>
FRAUDLENS_DATABASE_URL=postgresql+psycopg://fraudlens_runtime:<password>@<host>:5432/fraudlens?sslmode=verify-full&sslrootcert=/path/to/db-root.pem
FRAUDLENS_MAX_PENDING_OUTBOX_EVENTS=10000
FRAUDLENS_RATE_LIMIT_STORAGE_URI=rediss://<host>:6379/0?ssl_cert_reqs=required
FRAUDLENS_BROKER_URL=rediss://<broker-host>:6379/1?ssl_cert_reqs=required
FRAUDLENS_MODEL_PUBLIC_KEY_FILE=artifacts/model_signing_public.pem
FRAUDLENS_FEATURE_PROVIDER=fraudlens.feature_provider:create_issuer_feature_provider
FRAUDLENS_OIDC_ISSUER=https://identity.example/tenant/v2.0
FRAUDLENS_OIDC_CLIENT_ID=<oidc-client-id>
FRAUDLENS_OIDC_CLIENT_SECRET=<oidc-client-secret>
FRAUDLENS_OIDC_REDIRECT_URI=https://fraudlens.example/auth/oidc/callback
FRAUDLENS_ISSUER_API_BASE_URL=https://issuer-adapter.example
FRAUDLENS_ISSUER_API_TOKEN=<issuer-service-token>
FRAUDLENS_ISSUER_SOURCE_SYSTEM=issuer-prod
FRAUDLENS_ISSUER_RESPONSE_PUBLIC_KEY_FILE=/run/secrets/issuer-response-ed25519.pem
FRAUDLENS_ISSUER_RESPONSE_KEY_ID=issuer-key-2027-01
FRAUDLENS_ISSUER_FEATURE_MAP_JSON={"Amount":"facts.amount","MCC":"facts.mcc"}
FRAUDLENS_ISSUER_CLIENT_CERT_FILE=/run/secrets/issuer-client.crt
FRAUDLENS_ISSUER_CLIENT_KEY_FILE=/run/secrets/issuer-client.key
FRAUDLENS_ISSUER_CA_FILE=/run/secrets/issuer-ca.pem
FRAUDLENS_ISSUER_API_TIMEOUT_SECONDS=5
# Bundled generic signed HTTPS webhook; receiver must dedupe Idempotency-Key
FRAUDLENS_EVENT_HANDLER=fraudlens.webhook_handler:create_webhook_event_handler
FRAUDLENS_EVENT_WEBHOOK_URL=https://risk-ops.example/events
FRAUDLENS_EVENT_WEBHOOK_SECRET=<32-plus-random-characters>
FRAUDLENS_EVENT_WEBHOOK_TIMEOUT_SECONDS=5
# Or install a domain-specific module implementing handle_event(session, event):
# FRAUDLENS_EVENT_HANDLER=<installed_handler_module>:build_handler
~~~

Sign a trained model bundle offline using `fraudlens sign-model --bundle artifacts/model_bundle.joblib --private-key model_signing_private.pem`; deploy only the public key and signed manifest. Producer client credentials are issued individually with `fraudlens create-producer` and stored hashed in the database. In production, exchange the public ID and one-time client secret at `POST /oauth/token` using HTTP Basic authentication and `grant_type=client_credentials&scope=transactions:write`; send the returned 900-second access token as `Authorization: Bearer ...` to `/api/transactions`. `POST /oauth/revoke` revokes one access token, while `fraudlens revoke-producer` immediately disables the client and all its tokens. `FRAUDLENS_PRODUCER_TOKEN` is a development simulator convenience only; do not configure it on the production web service.

Apply schema changes before starting the application with `fraudlens db-upgrade` in a one-shot migration job. Supply `FRAUDLENS_MIGRATION_DATABASE_URL` only to that job; it must be absent from the long-running web and worker environments (production startup rejects it). The migration login owns schema changes and installs forced row-level security policies. The one-shot job receives both `FRAUDLENS_DATABASE_URL` (runtime target) and `FRAUDLENS_MIGRATION_DATABASE_URL` (migrator target), then exits before web/worker services start. The runtime FRAUDLENS_DATABASE_URL must use a different login with SELECT/INSERT/UPDATE grants only; it must not own protected tables or have SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB or public-schema CREATE privileges. Application startup validates these restrictions and refuses an unmigrated PostgreSQL database. Tenant-scoped web sessions set a transaction-local tenant context.

The repository CI applies Alembic under a separate migration identity, checks RLS under the restricted runtime identity, then performs a PostgreSQL custom-format backup/restore and repeats the isolation test against the restored database. This verifies the CI recovery path; it does not establish a production RPO/RTO, backup-retention policy or failover readiness.

Production disables the web-process SSE endpoint and uses five-second authenticated polling instead. CSV batch scoring is also disabled in production because no trusted, signed batch-source contract exists; production scoring must use authenticated producers and the signed feature-provider path. Scored transactions create a tenant-scoped PostgreSQL outbox record in the same database transaction. Ingestion checks the tenant's pending + processing outbox depth and returns `503 BACKPRESSURE` with `Retry-After: 5` once `FRAUDLENS_MAX_PENDING_OUTBOX_EVENTS` is reached. Security administrators can inspect the tenant queue at `/api/ops/summary`. Run `fraudlens outbox-worker` separately to publish to Redis Streams; failed publishes retry with exponential backoff and exhausted attempts enter `fraudlens:events:dead`. Run `fraudlens outbox-consumer` separately to use consumer groups, reclaim stale pending messages, process a configured handler, commit a receipt keyed by tenant + logical consumer group + stable outbox UUID, and ACK only after the database transaction succeeds. Different worker process names in one group share receipts; distinct groups can process the same event independently. The Redis stream-entry ID is used only for ACK/reclaim and is distinct from stable `event_id`. Poison events and repeatedly failing handlers enter `fraudlens:events:consumer-dead` after the delivery ceiling. Primary and dead-letter streams are not automatically trimmed: configure Redis persistence, monitor storage, and apply operator-controlled retention only after checking every consumer group's delivery/ACK state and the forensic retention requirement. Delivery is at-least-once, not exactly-once; external side effects must use stable `event_id` as their idempotency key. A concrete business handler, broker failover and end-to-end operational alerting remain deployment responsibilities.

For a full local start-up sequence and troubleshooting, see docs/REALTIME_RUNBOOK.md.

## 9. Drift monitoring

The separate reference monitoring webhook receiver lives in `src/fraudlens/monitoring_receiver.py`. It validates timestamped HMAC requests and stores durable idempotency receipts in its own SQLite/PostgreSQL database. It acknowledges durable receipt only; ticket creation, on-call paging and operational follow-up remain external integrations.

Platform ML engineers and platform security administrators can use `/model-monitoring` in the authenticated web workspace to review persisted matured-label incidents, inspect lifecycle evidence, acknowledge or resolve incidents with an auditable rationale, and inspect report snapshots. The page validates each stored report's SHA-256 digest. It is a read/manage surface only: the scheduled CLI job creates reports, and no fraud action is automated.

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
ruff check src tests scripts
```

For a reproducible synthetic transaction-ingestion throughput and p50/p95/p99 latency test, see [docs/LOAD_TESTING.md](docs/LOAD_TESTING.md). The harness uses a dedicated producer token and writes a JSON report; it does not create a production SLO or replace independent performance testing. For the implemented trust boundaries, threat scenarios, residual risks and pre-production security gates, see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). For the current independent-review evidence index and outstanding deployment gates, see [docs/AUDIT_HANDOFF.md](docs/AUDIT_HANDOFF.md).

## 12. Repository map

```text
fraudlens/
├── artifacts/                 # generated model bundle and report (ignored by Git)
├── data/                      # raw / processed data (ignored by Git)
├── docs/                      # architecture, evaluation protocol, roadmap and threat model
├── reports/                   # generated scoring and drift reports (ignored by Git)
├── src/fraudlens/
│   ├── data/                  # input schema, loading, splitting
│   ├── models/                # model factory, training and walk-forward backtesting
│   ├── web/                   # Flask dashboard, REST API and local SSE / production polling
│   ├── cli.py                 # demo-data / train / backtest / score / drift / matured-label monitor / serve / workers
│   ├── realtime.py            # event validation and single-transaction scoring
│   ├── simulator.py           # synthetic event producer
│   ├── drift.py               # PSI
│   ├── explain.py             # optional SHAP integration
│   ├── metrics.py             # rare-event metrics, bootstrap intervals and cost thresholds
│   ├── model_monitoring.py    # multi-cohort monitoring, durable run snapshots and incidents
│   ├── monitoring_notifications.py # signed webhook outbox, retry and dead-letter delivery
│   ├── outbox.py               # tenant-scoped transactional outbox publisher
│   ├── stream_consumer.py      # Redis consumer groups, idempotency and DLQ handling
│   ├── scoring.py             # batch risk scoring and ranking
│   └── storage.py             # tenant, event, case, audit and queue persistence
└── tests/
```

Container security is part of CI. The latest fully green checkpoint (#982, commit `d50510e45b61d1f50055896713a815a36d8be34a`) built the production image, verified the non-root runtime, generated a CycloneDX SBOM and passed the strict Trivy HIGH/CRITICAL gate. The SBOM file received a Sigstore build-provenance attestation; the SBOM and raw Trivy report are retained as 90-day workflow artifacts. CodeQL #6 completed security-extended analysis for Python, JavaScript and GitHub Actions, with SARIF reports retained for 90 days. Findings still require human triage; successful analysis/upload is not a zero-alert assertion. The earlier Debian 13.8 image with 17 HIGH findings is historical evidence for a superseded image, not the current Chainguard/Wolfi image. See [docs/CONTAINER_SECURITY.md](docs/CONTAINER_SECURITY.md) and [docs/AUDIT_HANDOFF.md](docs/AUDIT_HANDOFF.md) for the exact evidence and limits. Python-package audit and operating-system image scanning are separate controls.

## 13. What is not implemented yet

This codebase includes a local near-real-time simulation and reusable production-integration primitives, not a production payment-control platform. The remaining gates are listed in [docs/ROADMAP.md](docs/ROADMAP.md) and indexed for independent review in [docs/AUDIT_HANDOFF.md](docs/AUDIT_HANDOFF.md). They include a live issuer/processor sandbox, a domain-specific downstream handler, external immutable audit storage, production secret/key rotation, independent-failure-domain broker and database recovery, production-scale performance evidence, longer-period/entity-aware model evaluation, tenant-specific model routing and independent penetration testing. PostgreSQL 16 CI exercises logical backup/restore and physical base-backup plus archived-WAL PITR; Redis CI exercises Sentinel failover and single-host network-partition fencing. The current training pipeline also offers opt-in purged chronological entity-disjoint partitions, with purge counts recorded in the training manifest. CI runs CodeQL security-extended analysis and weekly Dependabot version-update checks for Python and GitHub Actions. These are code-level controls, not production retention, off-host disaster recovery, multi-AZ failover or deployment RTO/RPO evidence.
