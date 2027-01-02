# FraudLens ingestion and investigation runbook

FraudLens currently demonstrates a near-real-time fraud scoring and investigation workflow. It does not connect to a bank, merchant acquirer, card network or payment authorization system.


## Redis Streams circuit breaker and outage recovery

The publisher and consumer worker entry points wrap Redis Streams commands in a thread-safe, per-process circuit breaker. The default policy opens after five consecutive broker command failures and permits one half-open recovery probe after 30 seconds. Configure with:

~~~text
FRAUDLENS_BROKER_CIRCUIT_FAILURE_THRESHOLD=5
FRAUDLENS_BROKER_CIRCUIT_RESET_TIMEOUT_SECONDS=30
~~~

The threshold accepts 1–20 failures and the reset timeout accepts 1–300 seconds. A successful Redis command closes the breaker and resets the consecutive-failure count. Redis `BUSYGROUP` during consumer-group creation is treated as an expected idempotent condition, not an outage.

When the publisher circuit opens, already-claimed but not-yet-published outbox rows have their leases released and their attempt counters restored; their original retry eligibility is preserved. Rows whose Redis publish actually failed follow the existing exponential-backoff path. When the consumer circuit opens or a broker command fails, the worker logs only a sanitized error class and retries on its next loop. A message whose database receipt committed but whose ACK failed is safe to redeliver because the tenant-scoped receipt suppresses duplicate processing.

This circuit breaker is process-local. Separate worker processes have independent breaker state; it is not a distributed lock or a broker failover mechanism. Redis availability, persistence, replication, backup and failover must still be provisioned and tested in the deployment environment. During an outage, do not manually delete pending stream entries or outbox records. Restore broker service, verify worker recovery and queue drainage, then inspect DLQ growth and replay records only through the guarded replay commands.

### Worker isolation, broker recovery and synthetic issuer load checks

Run the process-isolation and broker-recovery regression tests:

~~~powershell
python -m pytest -q tests/test_worker_process_isolation.py tests/test_broker_resilience.py tests/test_outbox.py tests/test_stream_consumer.py
~~~

The process-isolation test starts independent Python workers with the `spawn` start method and verifies issuer and Redis circuit-breaker state is process-local. The publisher and consumer recovery tests simulate an outage, advance a deterministic monotonic clock through the reset interval, and verify that a successful half-open probe restores publishing or reading.

Run the synthetic issuer-adapter load check with its latency report:

~~~powershell
python -m pytest -s -q tests/test_feature_provider.py -k synthetic_concurrency_load
~~~

This test submits 192 synthetic signed responses through 12 concurrent threads. It exercises the adapter's per-thread HTTP-session allocation, response parsing, Ed25519 signature verification, identity/schema checks and numeric feature mapping. It prints throughput and p50/p95/p99/max request latency, and verifies that all sessions close. The fake transport performs no network I/O and uses no issuer credentials. These measurements are a local code-path benchmark only: they do not represent partner network latency, a real issuer's rate limits, full application ingestion, sustained production traffic or an SLA.

### Real Redis integration coverage

CI starts an isolated Redis 7.4 service and runs `tests/integration/test_redis_streams.py`. These integration checks exercise real Redis Streams consumer-group reads, pending-entry ownership transfer with XAUTOCLAIM, ACK removal, a forced disconnect of an established redis-py TCP connection followed by a successful reconnect/half-open probe, and a real SQLite-outbox → Redis Stream → database-receipt consumer round trip with duplicate delivery.

The forced-disconnect test leaves the Redis server running. It verifies client transport recovery and circuit-breaker reopening/closure; it is **not** a Redis server restart, replica promotion, Sentinel/Cluster failover, persistence recovery or regional disaster-recovery exercise. Those must be run against the actual deployment topology with a documented RTO/RPO and data-loss objective.

Run the integration checks against a local Redis 7.x service:

~~~powershell
$env:FRAUDLENS_TEST_REDIS_URL = "redis://127.0.0.1:6379/15"
python -m pytest -q tests/integration/test_redis_streams.py
~~~

Use a disposable Redis database/instance only. The tests delete only their uniquely named CI stream keys and do not flush the configured Redis database.


### Real Redis Sentinel primary-failover integration

CI #938 provisions an isolated Redis 7.4 topology with one primary, one replica and three Sentinel peers configured with quorum two. It waits for all Sentinels to discover one another, stops one Sentinel, then shuts down the actual primary. The test verifies that the remaining two Sentinels elect a leader and promote the replica, that a direct old-primary write opens the shared application circuit breaker, and that a half-open write through the Sentinel-aware client succeeds after promotion while replicated pre-failure data remains available. CI #938 also restarts the former primary, verifies that Sentinel has reconfigured it as a replica of the promoted primary, waits for its replication link to become healthy, and confirms that a new key written on the promoted primary reaches the rejoined node.

Run the focused test in an equivalent isolated topology with:

~~~powershell
$env:FRAUDLENS_TEST_REDIS_SENTINEL_URLS = "redis://redis-sentinel-1:26379/0,redis://redis-sentinel-2:26379/0,redis://redis-sentinel-3:26379/0"
$env:FRAUDLENS_TEST_REDIS_PRIMARY_HOST = "<primary-container-ip>"
$env:FRAUDLENS_TEST_REDIS_REPLICA_HOST = "<replica-container-ip>"
python -m pytest -q tests/integration/test_redis_sentinel_failover.py
~~~

The CI topology starts the replica against the primary's numeric container IP, monitors that same IP in all three Sentinel instances, mounts a writable directory for each Sentinel's atomic configuration rewrite, and uses a less aggressive 10-second down detector to avoid false replica-down decisions on a single CI runner. It confirms that each Sentinel sees two peers, then stops the third Sentinel before fault injection so the two remaining members must satisfy quorum two. A direct client to the failed primary drives the breaker-open assertion, while a separate Sentinel-aware client shares the breaker for the half-open recovery assertion. The test waits for Sentinel to discover the replica and then expects it to advertise the promoted replica's IP. Set the two host variables to the numeric addresses shown by `docker inspect` for the primary and replica. The three Sentinel URLs must point to the three members in the disposable topology. The replica and Sentinel must agree on the primary address; using an alias for one and an IP for the other can make Sentinel reject the replica as an eligible promotion candidate. The Sentinel test uses a disposable, unauthenticated Docker network and must never target a shared or production Redis deployment. Three Sentinel containers share one CI host, so this verifies 2-of-3 quorum behaviour with one Sentinel unavailable, plus old-primary rejoin and replication after promotion. It does not establish independent failure-domain or multi-AZ resilience, arbitrary network-partition behaviour, disk/AOF recovery, replica-loss tolerance, regional disaster recovery, production retention, or an RTO/RPO. Production must provision and test its own authenticated topology, Sentinel quorum across failure domains, persistence and backups, network policy, alerting and failover/restore objectives.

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

Open http://127.0.0.1:5000/login and sign in. The public health endpoint exposes liveness only; authenticated investigator routes are tenant-scoped. Platform ML engineers and platform security administrators can open http://127.0.0.1:5000/model-monitoring to inspect tenant-scoped matured-label monitoring reports and incidents. The page verifies stored report digests and records acknowledgement/resolution rationale through the protected API; evaluations are still produced by the scheduled CLI jobs.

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

Production requires FRAUDLENS_FEATURE_PROVIDER=module:factory implementing build_features(...). The repository includes a generic signed mTLS issuer REST adapter at fraudlens.feature_provider:create_issuer_feature_provider; it is selected with FRAUDLENS_FEATURE_PROVIDER=fraudlens.feature_provider:create_issuer_feature_provider. The production app passes facts=None; the adapter independently fetches canonical transaction facts from the issuer endpoint, verifies the Ed25519 signature and issuer key ID, checks source-system/tenant/producer/transaction/schema/event-time bindings and freshness, maps only configured numeric fields beneath facts, and returns the exact feature schema embedded in the model bundle together with source provenance. Producer-supplied facts and feature vectors are rejected in production. The generic contract has test coverage but is not wired to a real issuer; the operator must implement the endpoint, mTLS credentials, signing key publication and field mapping in an issuer sandbox.

The feature schema version must match the model bundle's feature_schema_version. Retrain or promote the model and adapter together when changing the feature contract.

### Bundled signed issuer adapter configuration

For the bundled adapter set:

~~~text
FRAUDLENS_FEATURE_PROVIDER=fraudlens.feature_provider:create_issuer_feature_provider
FRAUDLENS_ISSUER_API_BASE_URL=https://issuer-adapter.example
FRAUDLENS_ISSUER_API_TOKEN=<service token, 32+ characters>
FRAUDLENS_ISSUER_SOURCE_SYSTEM=issuer-sandbox
FRAUDLENS_ISSUER_RESPONSE_PUBLIC_KEY_FILE=/run/secrets/issuer-response-ed25519.pem
FRAUDLENS_ISSUER_RESPONSE_KEY_ID=issuer-ed25519-2027
FRAUDLENS_ISSUER_FEATURE_MAP_JSON={"Amount":"facts.amount","MCC":"facts.mcc"}
FRAUDLENS_ISSUER_CLIENT_CERT_FILE=/run/secrets/fraudlens-client.crt
FRAUDLENS_ISSUER_CLIENT_KEY_FILE=/run/secrets/fraudlens-client.key
FRAUDLENS_ISSUER_CA_FILE=/run/secrets/issuer-ca.pem
FRAUDLENS_ISSUER_API_TIMEOUT_SECONDS=5
~~~

The adapter performs an HTTPS GET at /v1/tenants/{tenant_id}/producers/{producer_id}/transactions/{transaction_id} with event_time and schema_version query parameters. Requests use the issuer service token and mutual TLS; server certificates are verified against the configured CA. Redirects are disabled. The issuer must return HTTP 200 and a JSON record containing key_id, source_system, record_id, record_version, tenant_id, producer_id, transaction_id, event_time, schema_version, signed_at, facts and Base64 signature.

The signature covers the canonical UTF-8 JSON object with the signature field removed, sorted keys, compact separators, Unicode preserved and NaN/Infinity rejected. The response signing key must be Ed25519 and its configured key ID must exactly match. The signed time must be no more than five minutes old or one minute in the future. The feature map is a JSON object from model input names to safe dotted paths under facts; values must be finite numeric values. The adapter rejects sensitive payment-authentication fields, duplicate JSON keys, oversized responses, mismatched identity/schema/event timestamps and invalid signatures. The verified source record ID/version/key ID and verification status are persisted. A unique index blocks replay of the same source record for a tenant/producer, even if the producer changes its transaction ID.

The issuer contract is application-defined. A bank/processor must explicitly implement and test this API; do not assume an existing issuer provides it. Protect the service token, client private key and CA/public key material through the deployment secret-management process. Rotate signing keys by publishing a new trusted public key and key ID, then update the FraudLens configuration through a controlled deployment.


## API behaviour

- GET /api/health — unauthenticated liveness probe.
- GET /api/ready — database and model readiness probe.
- POST /api/transactions — bearer-authenticated producer ingestion; response includes the transaction ID, risk tier and case-created flag only.
- POST /oauth/token — production OAuth2 client_credentials token endpoint.
- POST /oauth/revoke — authenticated access-token revocation.
- GET /api/realtime/summary — signed-in user's tenant summary.
- GET /api/realtime/events?after=0&limit=50 — signed-in user's tenant event feed.
- GET /api/stream — signed-in user's tenant SSE stream in development/testing; production returns `503 STREAM_TRANSPORT_DISABLED` and the dashboard polls the tenant event feed every five seconds.
- GET /api/models/monitoring/delayed-label-drift — platform-model-governance-only, tenant-scoped matured-label monitoring over complete, non-overlapping UTC cohorts; accepts bounded cohort_count, cohort_days and maturation_hours query parameters.
- GET /api/models/monitoring/runs?limit=20 — recent tenant-scoped immutable monitoring snapshots and report digests.
- GET /api/models/monitoring/runs/{run_id} — retrieve one tenant-scoped snapshot and verify its canonical SHA-256 digest; returns HTTP 409 if integrity does not match.
- GET /api/models/monitoring/alerts?status=OPEN&limit=100 — tenant-scoped active or historical incidents.
- GET /api/models/monitoring/alerts/{id}/events — append-only lifecycle history for one tenant alert.
- POST /api/models/monitoring/alerts/{id}/acknowledge — platform model-governance operator acknowledgement with a 20–500 character rationale.
- POST /api/models/monitoring/alerts/{id}/resolve — resolve an acknowledged incident with a 20–500 character rationale.
- GET /api/ops/summary — security-admin-only tenant outbox health plus shared-broker health. It reports pending/processing/dead outbox rows, oldest unpublished age, backlog limit, tenant consumer-receipt count, Redis stream/DLQ lengths, consumer-group pending counts, and a bounded sample of messages pending for at least five minutes. The `alerts` array can include `OUTBOX_BACKPRESSURE`, `OUTBOX_DEAD_LETTERS_PRESENT`, `BROKER_UNAVAILABLE`, `PUBLISHER_DLQ_NOT_EMPTY`, `CONSUMER_DLQ_NOT_EMPTY`, `CONSUMER_PENDING_AGE_UNAVAILABLE`, and `CONSUMER_MESSAGES_STALLED`. Pending-age sampling is capped at 100 entries per consumer group. Broker metrics are explicitly global to the shared Redis instance; they are not tenant-attributed.


## Matured-label monitoring

The read-only evaluation endpoint calculates the current champion's performance over complete, non-overlapping UTC cohorts:

```text
GET /api/models/monitoring/delayed-label-drift
GET /api/models/monitoring/delayed-label-drift?cohort_count=8&cohort_days=7&maturation_hours=24
```

The default report compares the latest fully matured seven-day cohort with the preceding three cohorts. It uses the latest append-only adjudication revision and requires at least 100 scored labelled events, 10 positives and 10 negatives per cohort. Alerts are advisory heuristics, not validated production control limits.

### Durable runs and incident workflow

Scheduled runs are persisted as immutable tenant-scoped report snapshots with a SHA-256 digest. Matching signals for the same tenant, environment, champion version and alert code update one active incident's last-seen time and occurrence count rather than opening a new incident every day. Each opening, recurrence, acknowledgement and resolution creates an append-only lifecycle event. Resolving an incident closes that incident; a later recurrence opens a new incident ID.

Platform ML engineers and platform security administrators can inspect history:

```text
GET /api/models/monitoring/runs?limit=20
GET /api/models/monitoring/alerts?status=OPEN&limit=100
GET /api/models/monitoring/alerts/{alert_id}/events
```

The lifecycle is `OPEN` -> `ACKNOWLEDGED` -> `RESOLVED`. Acknowledgement and resolution require separate operator actions and a 20–500 character rationale. Repeated signals do not erase an acknowledgement. The database requires a matching immutable operator event for each status transition. This workflow is not a fraud decision and does not change scoring thresholds or model deployments.

### Scheduled runner

Run from a dedicated scheduled process using the restricted application database identity. Run all active tenants in one invocation:

```powershell
fraudlens monitor-label-drift --all-active-tenants --cohort-count 8 --cohort-days 7 --maturation-hours 24 --output reports/matured_label_drift.json
```

For a controlled subset, repeat `--tenant-id`:

```powershell
fraudlens monitor-label-drift --tenant-id 12 --tenant-id 18 --output reports/matured_label_drift.json
```

The all-tenant command writes one JSON file per tenant using a `.tenant-{id}` suffix. Reports are stored in the database before webhook delivery is attempted. The scheduler should prevent overlapping invocations and should alert on non-zero exits or a missing run record. A daily schedule is a reasonable initial operating cadence; tune it to label maturity and the deployment's monitoring policy. Schedule evaluation daily and retry dispatch separately every five minutes. This prevents short backoff windows from being stretched to the next daily evaluation. Example Linux cron entries (the process environment must already contain the secret values):

```cron
15 2 * * * cd /opt/fraudlens && /opt/fraudlens/.venv/bin/fraudlens monitor-label-drift --all-active-tenants --output /var/lib/fraudlens/reports/matured_label_drift.json >> /var/log/fraudlens-monitoring.log 2>&1
*/5 * * * * cd /opt/fraudlens && /opt/fraudlens/.venv/bin/fraudlens dispatch-monitoring-notifications --all-active-tenants --batch-size 25 >> /var/log/fraudlens-notification-dispatch.log 2>&1
```

Configure the same command as a dedicated Cron Job on the hosting platform when using managed application services. Do not expose the database to a public runner merely to enable scheduling; run inside the private network or use a private connector.

### Linux systemd scheduling templates

The repository includes hardened oneshot services and persistent timers under `deploy/systemd/`:

- `fraudlens-monitoring-evaluate.timer` starts matured-label evaluation daily at 02:15.
- `fraudlens-monitoring-dispatch.timer` retries due webhook deliveries every five minutes.

Both services use the dedicated `fraudlens` OS account, `/opt/fraudlens/.venv`, the restricted runtime database URL and a root-managed environment file. The units do not contain credentials and do not expose the migration database URL.

Install on a Linux host after deploying the application into `/opt/fraudlens` and creating the `fraudlens` user/group:

~~~bash
sudo install -d -o root -g root -m 0750 /etc/fraudlens
sudo install -o root -g root -m 0600 /dev/null /etc/fraudlens/monitoring.env
sudoedit /etc/fraudlens/monitoring.env
~~~

Populate that file from the deployment's approved production runtime environment. It must include `FRAUDLENS_ENV=production`, the runtime-only `FRAUDLENS_DATABASE_URL` and all other production-required settings. For webhook delivery, also add `FRAUDLENS_MONITORING_WEBHOOK_URL` and `FRAUDLENS_MONITORING_WEBHOOK_SECRET`. Do **not** include `FRAUDLENS_MIGRATION_DATABASE_URL` in this file; the scheduled processes use the DML-only runtime role. Keep the file root-owned with mode 0600.

Install and enable the evaluation timer:

~~~bash
sudo install -o root -g root -m 0644 deploy/systemd/*.service /etc/systemd/system/
sudo install -o root -g root -m 0644 deploy/systemd/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fraudlens-monitoring-evaluate.timer
~~~

Only after the sender URL/secret and the receiver endpoint have been configured and tested, enable the retry timer:

~~~bash
sudo systemctl enable --now fraudlens-monitoring-dispatch.timer
~~~

Set the host timezone to UTC for predictable scheduling. Validate each oneshot manually before enabling timers:

~~~bash
sudo systemctl start fraudlens-monitoring-evaluate.service
sudo journalctl -u fraudlens-monitoring-evaluate.service --no-pager
sudo systemctl start fraudlens-monitoring-dispatch.service
sudo journalctl -u fraudlens-monitoring-dispatch.service --no-pager
systemctl list-timers 'fraudlens-monitoring-*'
~~~

A systemd oneshot service is not started again while its previous invocation is still active. Monitor failures and non-zero exits through journald/host monitoring. The templates do not provision a host, set its firewall, provision the database, install OIDC/issuer credentials or create an on-call rotation.

### Optional signed webhook delivery

External notification is disabled when the following variables are absent. Configure both in the scheduled job's secret store, not in the repository or application request environment:

```text
FRAUDLENS_MONITORING_WEBHOOK_URL=https://risk-ops.example/fraudlens/monitoring
FRAUDLENS_MONITORING_WEBHOOK_SECRET=<at-least-32-random-characters>
FRAUDLENS_MONITORING_WEBHOOK_TIMEOUT_SECONDS=5
```

The URL must be HTTPS on the default port, without embedded credentials, query parameters or fragments. The sender verifies TLS, refuses redirects, and signs the exact request body with HMAC-SHA256 over `timestamp + "." + raw_body`. Headers are `X-FraudLens-Timestamp`, `X-FraudLens-Signature: v1=<hex>` and `Idempotency-Key`. Only aggregate monitoring metadata is sent; transaction records, customer identifiers and feature payloads are not included.

The receiver must:
1. Reject timestamps outside its short freshness window (five minutes is recommended).
2. Recompute the HMAC and compare it in constant time.
3. Durably store the `Idempotency-Key` before applying the notification side effect.
4. Return 2xx only after durable acceptance. Repeated delivery with the same key must not repeat the side effect.

Notifications use a tenant-scoped outbox. Delivery claims have leases; failures use bounded exponential backoff (starting at 30 seconds, capped at one hour), and the default maximum is eight attempts before `DEAD`. A later scheduled invocation dispatches due retries. The outbox retains delivery status and a bounded error code, not request secrets or remote response bodies. Delivery is at-least-once: the receiver's idempotency implementation is mandatory. Configure network egress controls so the scheduled process can reach only the approved notification receiver.

The webhook adapter does not provision an external receiver, create an on-call rotation, or guarantee that a human responds. Those deployment and operational controls require explicit setup and verification. Alert thresholds remain initial heuristics and require model-risk validation before they are used as operational control limits.

### Reference durable receiver service

The repository now includes a separately deployable reference receiver at `fraudlens.monitoring_receiver`. It implements the receiver contract above: a five-minute timestamp window, HMAC-SHA256 verification over the exact raw request body, constant-time signature comparison, duplicate-JSON-key rejection, a 256 KiB body limit and durable idempotency receipts. It supports SQLite for local demonstrations and PostgreSQL for a separate service deployment.

The receiver exposes:

- `POST /webhooks/fraudlens/monitoring` — accept a signed monitoring notification.
- `GET /health/live` — process liveness.
- `GET /health/ready` — database and receipt-table readiness.

A new delivery returns HTTP 202 only after its receipt has committed. An exact replay with the same idempotency key and payload returns HTTP 200 without inserting another receipt. Reusing a key with a different payload returns HTTP 409. Invalid/stale signatures are rejected, and the receiver does not log raw notification bodies or signing secrets.

For a local-only demonstration, use a separate SQLite file and the same random signing secret as the sender:

~~~powershell
$env:FRAUDLENS_MONITORING_RECEIVER_DATABASE_URL = "sqlite:///monitoring_receiver.sqlite"
$env:FRAUDLENS_MONITORING_RECEIVER_SECRET = "<same-32-plus-random-characters-as-sender>"
fraudlens-monitoring-receiver-init-db
fraudlens-monitoring-receiver
~~~

The development server binds to 127.0.0.1 by default. It is not a production HTTPS server.

For production, deploy the receiver as a separate service behind an HTTPS reverse proxy and use a dedicated PostgreSQL database. Run `fraudlens-monitoring-receiver-init-db` once with a migrator database URL, then switch `FRAUDLENS_MONITORING_RECEIVER_DATABASE_URL` to a DML-only runtime URL before starting Gunicorn:

~~~text
FRAUDLENS_MONITORING_RECEIVER_DATABASE_URL=postgresql+psycopg://receiver_runtime:<password>@db-host:5432/fraudlens_receiver
FRAUDLENS_MONITORING_RECEIVER_SECRET=<same-32-plus-random-characters-as-sender>
~~~

~~~bash
fraudlens-monitoring-receiver-init-db
gunicorn --workers 2 --bind 0.0.0.0:$PORT 'fraudlens.monitoring_receiver:create_app()'
~~~

Configure the sender's `FRAUDLENS_MONITORING_WEBHOOK_URL` as `https://<receiver-host>/webhooks/fraudlens/monitoring`, and configure the same secret value in the sender's `FRAUDLENS_MONITORING_WEBHOOK_SECRET`. Keep the receiver's database private, restrict ingress to the sender's approved network path, enforce TLS at the reverse proxy, monitor readiness and database capacity, and define receipt retention/backup policy.

This is a durable transport receipt service, not a full case-management or on-call integration. It does not execute incident side effects, create tickets, page responders or prove human acknowledgement. Those still require a domain-specific downstream worker, an idempotent side-effect ledger and an operational response process.


Each producer has an independent OAuth client credential. The public ID and one-time client secret are stored/issued separately; only the SHA-256 secret digest is persisted. The request cannot choose its tenant. Transaction references are namespaced by tenant and producer. A repeated event ID from the same producer returns HTTP 409; the same external ID from another producer is a separate event. Producer rate limits use the authenticated producer ID.

In production, the producer exchanges its public ID/client secret at POST /oauth/token using HTTP Basic authentication and grant_type=client_credentials&scope=transactions:write. The endpoint returns an opaque access token valid for 900 seconds; only the token digest is stored. Use Authorization: Bearer <access_token> on POST /api/transactions. POST /oauth/revoke revokes one token; revoking the parent producer credential disables the client and all its previously issued tokens. The long-lived client secret is not accepted by the production ingestion endpoint. FRAUDLENS_PRODUCER_TOKEN remains a local development simulator convenience only.

Event time and model feature-schema version are persisted separately from the server receive timestamp. A model's raw score is not necessarily a calibrated fraud probability. No payment action is taken; MEDIUM/HIGH results enter a human investigation workflow.

## Production configuration

Production requires:

- PostgreSQL configured through FRAUDLENS_DATABASE_URL using sslmode=verify-full and a trusted sslrootcert path.
- A dedicated migration login and a separate DML-only runtime login. Neither may be SUPERUSER or BYPASSRLS; only the migration identity owns schema objects.
- TLS-protected Redis rate-limit storage, for example rediss://redis-host:6379/0?ssl_cert_reqs=required.
- A durable Redis Streams broker using verified TLS and authenticated Redis ACLs. Use either a direct `FRAUDLENS_BROKER_URL` with a stable managed failover endpoint, or native Sentinel mode using three or more `FRAUDLENS_BROKER_SENTINEL_URLS`, `FRAUDLENS_BROKER_SENTINEL_MASTER_NAME`, and a separate `FRAUDLENS_BROKER_SENTINEL_DATA_URL`. Sentinel control-plane and Redis data-node credentials are independent. It can be a separate Redis/Valkey instance from rate-limit storage.
- FRAUDLENS_MAX_PENDING_OUTBOX_EVENTS sets the per-tenant pending + processing outbox high-water mark (default 10000); ingestion fails closed with HTTP 503 while the queue is saturated or its state cannot be checked.
- The migration URL must exist only in the one-shot migration job; production web/worker startup rejects it when present.
- Production CSV batch scoring is disabled until a signed/trusted batch-source adapter is implemented. Use authenticated producers plus the trusted feature-provider contract.
- A strong FRAUDLENS_SECRET_KEY (32+ characters).
- An Ed25519 public key and a matching signed model artifact.
- An installed trusted feature-provider adapter configured through FRAUDLENS_FEATURE_PROVIDER=module:factory; for the bundled signed issuer connector, configure the issuer service token, mTLS certificate/key, CA, Ed25519 response public key/key ID and JSON field map.
- An HTTPS OIDC provider configured through FRAUDLENS_OIDC_ISSUER, FRAUDLENS_OIDC_CLIENT_ID, FRAUDLENS_OIDC_CLIENT_SECRET and FRAUDLENS_OIDC_REDIRECT_URI. Link each existing investigator account with fraudlens link-oidc-user; local-password login is disabled when OIDC is active.
- Individually issued producer client credentials. Production producers exchange the client secret for scoped OAuth2 access tokens; FRAUDLENS_PRODUCER_TOKEN is only for a development simulator.

### Direct Redis endpoint versus Sentinel-managed broker

The publisher, consumer and DLQ replay commands construct their broker through \`fraudlens.broker_client.create_broker_client\`. With only \`FRAUDLENS_BROKER_URL\`, FraudLens keeps the direct Redis connection path. For Sentinel, leave that variable unset and configure:

- \`FRAUDLENS_BROKER_SENTINEL_URLS\`: three or more comma-separated Sentinel URLs. Production URLs must be \`rediss://\`, verify certificates and hostnames, and carry the Sentinel-control-plane ACL password. All Sentinel members in this list must use the same ACL/TLS options.
- \`FRAUDLENS_BROKER_SENTINEL_MASTER_NAME\`: the exact service name configured by \`sentinel monitor\`.
- \`FRAUDLENS_BROKER_SENTINEL_DATA_URL\`: a Redis data-node URL carrying the Redis ACL identity, DB number and verified TLS options. Its host and port are seed placeholders; the Sentinel connection pool replaces them with the primary address returned by Sentinel. The Redis data-node ACL and Sentinel ACL must be independently provisioned.
- \`FRAUDLENS_BROKER_SENTINEL_MIN_OTHER_SENTINELS\`: minimum peer count advertised by the Sentinel queried by redis-py. The default of 1 permits a 2-of-3 topology to continue discovering the master with one peer down.

Use separate least-privilege ACL users: one allowed only the Sentinel commands required on Sentinel endpoints, and one allowed the required Streams commands on Redis data nodes. Do not grant \`+@all\` as a convenience. Both control-plane and data-plane URLs must use \`ssl_cert_reqs=required\`; keep hostname verification enabled and supply the appropriate CA bundle through \`ssl_ca_certs\`.

The application uses redis-py's \`Sentinel.master_for\` client, not a static primary connection. It discovers the current master when the connection pool establishes new connections and disconnects cached old-master connections when the advertised address changes. An in-flight command can still fail during transition; the outbox, idempotent consumers and operator verification remain necessary because publishing is at-least-once.

CI #947's real-primary test constructs the managed client through the same broker factory used by publisher, consumer and DLQ replay CLI workers. A separate `redis-sentinel-tls-auth` CI job starts TLS-only Redis and Sentinel services with a disposable CA, separate Sentinel/data ACL users and the default ACL user disabled; it exercises real certificate/hostname verification, authenticated master discovery, broker reads/writes and unauthenticated-client rejection. `tls-auth-clients no` is used in this test, so it validates TLS server authentication plus ACL authentication, not mutual TLS. The CI ACLs are scoped for the test commands; production must provision its own least-privilege ACLs and secret material.

### Live TLS and ACL Sentinel CI test

CI #951's \`redis-sentinel-tls-auth\` job creates a disposable certificate authority and a server certificate whose SAN covers the Redis and Sentinel service names. The primary, replica and all three Sentinel peers have TCP disabled and listen on TLS. The job uses separate Redis data-node ACL and Sentinel ACL profiles, disables the default user on both services, and connects through the same \`create_broker_client\` factory used by the publisher, consumer and DLQ replay commands. The application-facing Sentinel and data-node users are restricted to the commands and keys exercised by the integration test; the disposable \`sentinel-peer\` identity is deliberately broad only to permit Sentinel peer coordination.

The live test verifies Sentinel master discovery over TLS, writes and reads a Redis key and Stream entry with the Redis data-node ACL identity, checks the redis-py SSL connection classes and explicit hostname-verification option, and confirms that an unauthenticated client is rejected by both Sentinel and Redis data nodes. It does not use client certificates (\`tls-auth-clients no\`), so this is TLS server authentication plus Redis ACL authentication, not mutual TLS. The CI credentials and ACL profiles are ephemeral; production must use secret-manager-provisioned credentials and command/key/channel ACLs scoped to the actual workloads, independent failure domains and deployment-specific network policy.

### Migration and runtime role separation

Provision two PostgreSQL login roles with a database administrator. Set their passwords interactively; do not store passwords in SQL files or source control:

```sql
CREATE ROLE fraudlens_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE fraudlens_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT CONNECT ON DATABASE fraudlens TO fraudlens_migrator, fraudlens_runtime;
GRANT USAGE, CREATE ON SCHEMA public TO fraudlens_migrator;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
```

Run `fraudlens db-upgrade` in a one-shot deployment/migration job with FRAUDLENS_MIGRATION_DATABASE_URL set to the migrator URL and FRAUDLENS_DATABASE_URL set to the runtime URL. Both URLs must target the same PostgreSQL host, port and database, use distinct login roles, and use sslmode=verify-full with the trusted sslrootcert. **Do not inject FRAUDLENS_MIGRATION_DATABASE_URL into the long-running web service or worker environment.** The web service receives only FRAUDLENS_DATABASE_URL and the migration revision is checked at startup. After migration, grant the runtime role the DML and sequence privileges required by the application:

```sql
GRANT USAGE ON SCHEMA public TO fraudlens_runtime;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO fraudlens_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO fraudlens_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE fraudlens_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE ON TABLES TO fraudlens_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE fraudlens_migrator IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO fraudlens_runtime;
```

The web process refuses runtime roles with SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB, public-schema CREATE, or ownership of cases, transaction_events or audit_events. Do not grant DELETE or DDL rights unless a separately reviewed application feature requires them.

Alembic applies the tenant/event backfill and forced RLS policies before the web service starts. For a legacy PostgreSQL installation whose existing FraudLens tables are owned by an old application role, a DBA must transfer the relevant FraudLens table, sequence and migration-function ownership to `fraudlens_migrator` (or temporarily grant it membership in the current owner role) before running the bootstrap migration; do not make the runtime role a member of the migration/owner role. Review ownership and grants explicitly rather than using broad `REASSIGN OWNED` on a shared database. SQLite retains automatic schema setup for local development/tests; PostgreSQL never changes schema during app startup.

The PostgreSQL 16 CI job verifies migration under the migrator identity, tenant isolation under the restricted runtime identity, and a pg_dump/pg_restore round-trip followed by a second RLS test. Production backup retention, off-site protection, point-in-time recovery, restore RTO/RPO and failover still require environment-specific exercises.

## Durable event delivery and worker operations

A scored transaction, its optional investigation case/audit record, and a compact `outbox_events` row are committed in the same database transaction. The web request does not synchronously publish to Redis. If the broker is unavailable, the event remains pending in PostgreSQL and the ingestion response still reflects the committed scoring result.

The separate worker claims rows using a bounded lease. PostgreSQL workers use `FOR UPDATE SKIP LOCKED`; each claim also carries a random lease token so a late worker cannot overwrite a newer claim. The worker publishes a Redis Stream record with a stable outbox event ID, then marks the row published. Failed publishes use exponential backoff and eventually go to `fraudlens:events:dead` after the configured attempt limit. The outbox row remains available for investigation. Primary and dead-letter streams are not automatically trimmed: automatic `MAXLEN` trimming can delete messages that a consumer group has not acknowledged. Configure Redis persistence and storage alarms, and define retention only after checking consumer-group delivery/ACK state and forensic retention requirements.

Run one pass from a separate process:

```powershell
$env:FRAUDLENS_BROKER_URL = "redis://127.0.0.1:6379/1"
fraudlens outbox-worker --once --batch-size 100 --max-attempts 8
```

Run continuously under a process supervisor:

```powershell
fraudlens outbox-worker --poll-interval 1 --batch-size 100 --max-attempts 8
```

Production requires `FRAUDLENS_BROKER_URL` to use `rediss://` and `ssl_cert_reqs=required`. Keep this worker separate from the web process and do not expose the migration database URL to it. The worker uses the restricted runtime database role, iterates active tenants and dispatches each tenant under the transaction-local RLS context.

**Delivery guarantee:** publisher delivery is at-least-once, not exactly-once. A crash after Redis accepts XADD but before PostgreSQL records the published state can cause the same outbox event to be emitted again. The repository includes a Redis Streams consumer-group worker with stale-message reclaim, tenant-scoped database idempotency receipts, ACK-after-commit, a delivery-attempt ceiling and a consumer dead-letter stream. Configure Redis/Valkey 6.2 or newer for XAUTOCLAIM support and set FRAUDLENS_EVENT_HANDLER=module:factory in production.

Run one consumer pass:

~~~powershell
$env:FRAUDLENS_EVENT_HANDLER = "my_fraudlens_handlers:build_handler"
fraudlens outbox-consumer --group fraudlens-workers --consumer-name analyst-worker-01 --once --batch-size 100 --max-delivery-attempts 8
~~~

Run continuously under a process supervisor:

~~~powershell
fraudlens outbox-consumer --group fraudlens-workers --consumer-name analyst-worker-01 --batch-size 100 --block-ms 1000 --claim-idle-ms 60000 --max-delivery-attempts 8
~~~

The configured handler must implement handle_event(session, event). It runs inside the same database transaction as the consumed-event receipt; raise an exception to roll back both and leave the Redis message pending for retry. Consumer receipts are keyed by tenant ID, logical consumer group and the stable outbox UUID in the event_id field. Different worker process names in one group share that idempotency namespace; distinct groups can independently process the event. The Redis-generated stream-entry ID is a separate value used only for XACK and XAUTOCLAIM. Duplicate stable event IDs with the same payload are skipped and ACKed after the committed receipt is found. Reuse of a stable event UUID with different content is treated as poison and routed to fraudlens:events:consumer-dead. Repeated handler failures are also dead-lettered after max-delivery-attempts. The publisher DLQ is fraudlens:events:dead; the consumer DLQ is fraudlens:events:consumer-dead.

The database receipt makes database-local handler effects atomic with the receipt, but cannot make an arbitrary external HTTP side effect exactly-once. Any handler that calls an external service must pass the stable event_id as that service's idempotency key (or write its own transactional outbox in the handler's database transaction).

### Bundled signed HTTPS webhook handler

FraudLens includes a reusable HTTPS event sink at `fraudlens.webhook_handler:create_webhook_event_handler`. Configure it in the consumer process:

~~~text
FRAUDLENS_EVENT_HANDLER=fraudlens.webhook_handler:create_webhook_event_handler
FRAUDLENS_EVENT_WEBHOOK_URL=https://risk-ops.example/events
FRAUDLENS_EVENT_WEBHOOK_SECRET=<32-plus-random-characters>
FRAUDLENS_EVENT_WEBHOOK_TIMEOUT_SECONDS=5
~~~

The handler sends a compact JSON envelope using TLS certificate verification, an HMAC-SHA256 signature in `X-FraudLens-Signature`, and the stable outbox UUID in both `Idempotency-Key` and `X-FraudLens-Event-ID`. Redirects are disabled, timeouts are bounded, non-2xx responses cause consumer retry, and request exception details are not returned to logs. The receiver must verify the HMAC in constant time, persist the idempotency key, and return 2xx only after durable acceptance. Repeated deliveries with the same key must not repeat a business side effect. This is a generic integration adapter, not a fraud decision or case-management system; the receiving service and its domain semantics still require implementation and staging validation. Restrict outbound network access to the configured receiver at the infrastructure layer.

### Single-record dead-letter replay

Replay is an explicit operator action. First inspect the DLQ entry and verify why it failed:

~~~powershell
redis-cli XRANGE fraudlens:events:dead - +
redis-cli XRANGE fraudlens:events:consumer-dead - +
~~~

After fixing the underlying broker/handler/configuration problem, replay one entry by its Redis DLQ entry ID:

~~~powershell
fraudlens replay-dlq --source-stream fraudlens:events:dead --message-id 1800000000000-0
fraudlens replay-dlq --source-stream fraudlens:events:consumer-dead --message-id 1800000000001-0
~~~

The command accepts only those two source streams and always writes to fraudlens:events. It validates the stored envelope and stable outbox UUID before publishing. Publisher-DLQ replay additionally locks the tenant outbox row, verifies the DLQ payload and original timestamp against the persisted event, and changes the outbox state from dead to published only after Redis accepts the new entry. Consumer-DLQ replay restores the saved original stream fields; the existing database receipt suppresses a duplicate if the logical consumer group already committed the event.

The source DLQ entry is retained for audit. Replaying is at-least-once: a process crash after XADD but before the publisher outbox status commit can lead to a second replay. Consumers must retain their event-ID receipt records for at least as long as replay is permitted. The replay command refuses malformed or tampered envelopes; it does not repair poison payloads or edit their contents. Do not replay a consumer-DLQ entry until the handler failure has been fixed and the original message has been verified.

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

The dashboard uses local SSE only in development/testing. Production disables persistent SSE connections and polls the authenticated tenant event endpoint every five seconds to avoid tying up Gunicorn threads. Ingestion enforces per-tenant outbox high-water backpressure. `/api/ops/summary` exposes tenant outbox metrics and shared-broker health to security administrators, including a bounded sample of consumer messages idle for at least five minutes and alert codes for backlog saturation, dead rows, broker unavailability, DLQ growth and stalled consumers. The shared-broker metrics are global aggregates, not tenant-attributed. External alert routing, broker failover, Redis persistence/retention alarms and end-to-end consumer/business observability still require deployment-level monitoring. The publisher and consumer workers include tenant-scoped idempotency receipts, ACK-after-commit, stale-message reclaim and consumer DLQ handling. A production domain handler must still be installed and any external side effect must use stable event_id as its idempotency key. The generic signed issuer contract still requires a real issuer/processor sandbox integration and verified field semantics, data lineage, freshness/replay policies and online/offline feature parity. Deployment-specific OIDC tenant configuration, producer/client secret provisioning, external immutable audit replication, privacy/retention workflows, production load/latency and recovery tests, and an independent penetration test remain outstanding.

FraudLens remains a prototype/research platform. Do not connect it to live payment authorization or real cardholder data.

### Redis AOF process-crash recovery coverage

The dedicated `redis-aof-persistence-recovery` CI job starts Redis 7.4 with AOF enabled and `appendfsync always`, stores a marker and a Redis Stream delivery in a consumer group's pending-entry list, terminates the Redis process with SIGKILL, and starts the same container again with the same persistent data volume. The verification phase checks that the marker, stream entry, consumer group and unacknowledged delivery survive AOF replay, then acknowledges the entry and verifies that the pending count returns to zero.

This is a single-instance, same-host process-crash test. It does not prove survival of host loss, disk loss, volume corruption, replica lag, multi-zone failure, backup restoration, or the production deployment's RTO/RPO. It also does not validate a deployment configured with a weaker fsync policy such as `everysec`. Before production, run the same recovery and failover scenarios against the actual managed Redis/Valkey topology, persistence policy and independent failure domains, and record measured recovery time and data loss.

### Consumer process-crash recovery at the database-commit/Redis-ACK boundary

The Redis integration suite also launches a separate consumer process against a file-backed SQLite database and real Redis 7.4. The worker consumes a real stream entry, commits the handler's durable side effect and the tenant-scoped idempotency receipt in one database transaction, then is forcibly terminated exactly when it attempts `XACK`. The parent test verifies that the Redis entry remains pending while the receipt and side effect are durable. After the pending-idle threshold, a second consumer reclaims the entry with `XAUTOCLAIM`; the database receipt classifies it as a duplicate, the handler is not called again, and the recovered consumer acknowledges the Redis entry.

This test validates the specific crash window after the database commit and before Redis acknowledgement. It does not make arbitrary external HTTP side effects atomic with the database; external receivers must still durably deduplicate the stable event ID. It also does not establish recovery from database host loss or Redis host/volume loss.

### Publisher process-crash recovery after Redis XADD

The Redis integration suite launches a separate publisher process against a file-backed SQLite database and real Redis 7.4. The publisher commits its outbox lease, successfully appends the event to Redis, then is forcibly terminated before it can commit the outbox row as published. The test waits for the lease to expire and runs the normal dispatcher again. It verifies that the second attempt republishes the same stable outbox event ID under a distinct Redis Stream entry ID, marks the outbox row published, and increments the attempt count. The consumer then processes the first entry and classifies the second as a duplicate using the durable tenant/group/event receipt; both stream entries are acknowledged and the handler's durable effect occurs exactly once.

This confirms at-least-once publication across the XADD/DB-state crash window; it does not claim exactly-once transport. Duplicate Redis entries are expected in this failure window, so every consumer must retain durable idempotency for its logical consumer group.

### Live-primary network partition and stale-writer fencing

The dedicated `redis-sentinel-network-partition` CI job keeps the old Redis primary process running while dropping its ingress and egress traffic to the replica and all three Sentinel peers. The runner's published client connection remains reachable, so the test exercises a true asymmetric failure rather than a process shutdown. The primary uses Redis `min-replicas-to-write 1` and `min-replicas-max-lag 5`; once it no longer has a sufficiently current replica, Redis must reject writes with `NOREPLICAS`. Sentinel then promotes the replica. The test starts with a warmed connection pool to the former primary and proves that the production broker client treats the explicit `NOREPLICAS` response as a safe fencing signal: it closes stale connections, resets the Sentinel pool's cached master address, rediscovers the promoted primary and retries the rejected command once. It then removes the firewall rules and verifies the former primary rejoins as a replica and receives new data.

The Redis server-side replica-write fence is a deployment requirement, not a Redis Sentinel feature. Set and validate equivalent `min-replicas-to-write` and `min-replicas-max-lag` values on every production primary; tune the lag threshold against replication latency and failover objectives. Sentinel quorum alone does not prevent a partitioned old primary from accepting writes. The client retries only an explicit `NOREPLICAS` response because Redis confirms that the command was rejected. It does not retry ambiguous socket timeouts or connection resets, which could otherwise duplicate a command whose result was unknown.

The CI topology uses one runner host and one Docker network. It validates the stale-primary fencing code path but does not establish independent failure-domain quorum, arbitrary bidirectional/partial packet-loss behaviour across zones, disk-loss recovery, or production RTO/RPO. Repeat this test in the deployed topology with real network policies and record measured detection, promotion, client recovery and replication-rejoin times.

### PostgreSQL physical base-backup and archived-WAL PITR verification

CI job `postgres-pitr-recovery` runs PostgreSQL 16 with WAL archiving enabled. It creates a pre-target marker, takes a physical base backup using `pg_basebackup` with streamed backup WAL, chooses a UTC recovery target after the backup completes, then commits a second marker strictly after that time and verifies that the WAL segment containing the later transaction reaches the archive. The source is stopped and a separate PostgreSQL instance is started from the physical backup with `restore_command`, `recovery_target_time`, `recovery_target_inclusive = false` and `recovery_target_action = promote`.

The test passes only when the restored server has left recovery, the pre-target marker exists exactly once, and the post-target marker is absent. It records the chosen UTC target, archived WAL segment and CI-local restore duration. It validates the physical backup plus continuous-WAL recovery mechanism, rather than only a logical `pg_dump`/`pg_restore` round trip.

This CI topology uses temporary Docker named volumes on one GitHub-hosted runner. It does not validate production backup encryption, off-host or immutable retention, archive replication, volume/host loss, backup cataloguing, monitoring of WAL gaps, cross-region recovery or a production RTO/RPO. Production operations must continuously preserve every required WAL segment alongside a verified base backup, protect and retain the archive independently of the database host, and perform scheduled restore drills on the actual storage and network topology. The measured CI restore duration is not a production SLA.

