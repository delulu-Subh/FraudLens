# FraudLens ingestion and investigation runbook

FraudLens currently demonstrates a near-real-time fraud scoring and investigation workflow. It does not connect to a bank, merchant acquirer, card network or payment authorization system.

## Prerequisites

- Python 3.11–3.13.
- Dependencies installed with python -m pip install -e ".[all]".
- A trained artifacts/model_bundle.joblib file.
- No cloud account or paid service is required for the local simulation.

## 1. Train the development benchmark model

~~~powershell
fraudlens demo-data --output data/raw/demo_transactions.csv --rows 12000 --fraud-rate 0.015
fraudlens train --data data/raw/demo_transactions.csv --target-column Class --feature-schema-version legacy-pca-v1 --output artifacts/model_bundle.joblib
~~~

The simulator uses a development-only adapter for the benchmark's numeric PCA features. That path is not permitted in production.

## 2. Create investigator and producer identities

The database creates a default workspace automatically. Create a local administrator:

~~~powershell
fraudlens create-user --username admin --role security_admin
~~~

Create an individual producer credential:

~~~powershell
fraudlens create-producer --tenant default --name "local-simulator"
~~~

The CLI prints the token once. The database stores only its SHA-256 digest. Keep the token out of source control and revoke it when no longer required:

~~~powershell
fraudlens revoke-producer --public-id <producer-public-id>
~~~

For an isolated workspace, create a tenant first and assign both investigator and producer identities to it:

~~~powershell
fraudlens create-tenant --slug issuer-demo --name "Issuer Demo"
fraudlens create-user --username issuer-admin --role security_admin --tenant issuer-demo
fraudlens create-producer --tenant issuer-demo --name "issuer-sandbox"
~~~

## 3. Start the local dashboard

~~~powershell
fraudlens serve --host 127.0.0.1 --port 5000
~~~

Open http://127.0.0.1:5000/login and sign in. The public health endpoint exposes liveness only; authenticated investigator routes are tenant-scoped.

## 4. Generate synthetic events

In another terminal, set the one-time token printed by create-producer:

~~~powershell
$env:FRAUDLENS_PRODUCER_TOKEN = "<paste the producer token>"
fraudlens simulate --count 120 --interval 0.5 --anomaly-rate 0.08
~~~

- --count 0 runs continuously until Ctrl+C.
- --interval 0 sends events without a deliberate pause; it is not a throughput benchmark.
- --anomaly-rate controls synthetic feature perturbations. It is not the dataset fraud prevalence and does not guarantee model detections.

The simulator samples the saved model bundle's training background, adds small jitter and sometimes modifies amount and selected numeric features. It tags the event with a scenario for demonstration purposes; it does not send a fraud label to the model.

## Transaction contract

### Development benchmark path

~~~json
{
  "transaction_id": "demo-000001",
  "event_time": "2027-01-01T10:15:00+00:00",
  "schema_version": "legacy-pca-v1",
  "features": {
    "Time": 172801,
    "Amount": 42.5,
    "V1": 0.12,
    "V2": -0.22
  },
  "scenario": "baseline_simulation"
}
~~~

The feature list is abbreviated. Send every feature in the model bundle. This is strictly a development-only contract for anonymized benchmark data.

### Production contract

The production endpoint rejects caller-supplied features and facts. An authenticated producer sends only its transaction reference and event-time/schema metadata; the trusted adapter resolves the canonical facts independently:

~~~json
{
  "transaction_id": "issuer-event-000001",
  "event_time": "2027-01-01T10:15:00+00:00",
  "schema_version": "issuer-v1"
}
~~~

Production must be configured with an installed FRAUDLENS_FEATURE_PROVIDER=module:factory adapter implementing build_features(tenant_id, producer_id, transaction_id, facts, event_time, schema_version). The production app passes facts=None; the adapter must independently fetch canonical transaction facts from trusted issuer/processor systems using the tenant/producer-scoped transaction reference and return the exact feature schema embedded in the model bundle. Producer-supplied facts and feature vectors are rejected in production. This repository does not include a production issuer adapter; the operator must implement and validate that trust boundary.

The feature schema version must match the model bundle's feature_schema_version. Retrain or promote the model and adapter together when changing the feature contract.

## API behaviour

- GET /api/health — unauthenticated liveness probe.
- GET /api/ready — database and model readiness probe.
- POST /api/transactions — bearer-authenticated producer ingestion; response includes the transaction ID, risk tier and case-created flag only.
- GET /api/realtime/summary — signed-in user's tenant summary.
- GET /api/realtime/events?after=0&limit=50 — signed-in user's tenant event feed.
- GET /api/stream — signed-in user's tenant SSE stream.

Each producer has an independent credential. The credential digest, producer ID and tenant ID are stored server-side; the request cannot choose its tenant. Transaction references are namespaced by tenant and producer. A repeated event ID from the same producer returns HTTP 409; the same external ID from another producer is a separate event. Producer rate limits use the authenticated producer ID.

Event time and model feature-schema version are persisted separately from the server receive timestamp. A model's raw score is not necessarily a calibrated fraud probability. No payment action is taken; MEDIUM/HIGH results enter a human investigation workflow.

## Production configuration

Production requires:

- PostgreSQL configured through FRAUDLENS_DATABASE_URL using sslmode=verify-full and a trusted sslrootcert path.
- A non-superuser PostgreSQL application role without BYPASSRLS.
- TLS-protected Redis rate-limit storage, for example rediss://redis-host:6379/0?ssl_cert_reqs=required.
- A strong FRAUDLENS_SECRET_KEY (32+ characters).
- An Ed25519 public key and a matching signed model artifact.
- An installed trusted feature-provider adapter configured through FRAUDLENS_FEATURE_PROVIDER=module:factory.
- Individually issued producer credentials; set FRAUDLENS_PRODUCER_TOKEN only in the producer process that needs it.

The startup migration adds tenant and event-contract columns, backfills existing records into the default tenant and installs forced PostgreSQL row-level security policies for cases, transaction events and case audit events. Web database sessions set a transaction-local tenant identifier; the application checks that its PostgreSQL role is neither SUPERUSER nor BYPASSRLS. Policy installation currently requires schema ownership and is not yet split into a separate Alembic migration role. Do not grant this role SUPERUSER or BYPASSRLS.

A dedicated GitHub Actions integration job passes PostgreSQL RLS tests under a non-superuser, non-BYPASSRLS database owner. The test checks cross-tenant SELECT isolation and rejects a cross-tenant INSERT. Backup/restore, a least-privilege migration/runtime-role split and deployment-specific database failover tests remain outstanding.

## Expected local data flow

~~~text
Producer credential
    -> tenant/producer identity lookup
    -> event envelope validation
    -> server-side feature-provider adapter
    -> exact model feature-schema validation
    -> champion model scoring
    -> tenant-tagged transaction event
    -> MEDIUM/HIGH investigation case + audit event
    -> tenant-scoped SSE/dashboard
~~~

## Troubleshooting

- MODEL_NOT_READY: train a model, sign it for production and verify FRAUDLENS_MODEL_BUNDLE.
- UNAUTHORIZED: check that the producer token is active and copied accurately; it is displayed once at creation.
- DUPLICATE_TRANSACTION: issue a new transaction ID or investigate why the producer reused an ID.
- INVALID_TRANSACTION: check timezone-aware event time, model feature-schema version, prohibited facts and the configured feature adapter's output contract.
- FEATURE_PROVIDER_UNAVAILABLE: inspect protected server logs and verify the installed adapter module/factory and its upstream dependencies.
- No HIGH alerts: synthetic perturbations may not cross the model's threshold. Do not hardcode expected decisions.

## Remaining production gap

The local SSE implementation polls the database and is a demonstration architecture, not a horizontally scalable stream processor. FraudLens still needs a transactional outbox, durable broker/worker processing, retries and dead-letter queues, replay/backpressure, online/offline feature-store parity, identity-provider integration (OIDC/mTLS), a full Alembic migration history, external immutable audit replication, privacy/retention workflows, load/recovery testing and an independent penetration test.

FraudLens remains a prototype/research platform. Do not connect it to live payment authorization or real cardholder data.
