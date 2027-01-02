# FraudLens engineering roadmap

FraudLens is a prototype/research platform. Roadmap checkboxes represent implemented code in the repository, not independent production certification.

## Milestone 1 — Research baseline

- [x] Supervised and anomaly-detection benchmark models.
- [x] Chronological train/validation/test workflow when a time column is available.
- [x] Validation-only threshold selection and rare-event metrics.
- [x] Investigator-budget metrics and reproducibility metadata.
- [x] Walk-forward temporal backtesting.
- [x] Configurable random seed across data splitting and supervised/anomaly model estimators.
- [x] Absolute investigator-budget Precision@K, Recall@K and fraud-capture metrics.
- [x] Stratified row-bootstrap percentile intervals for AP, operating precision/recall, estimated cost and top-1% capture (with temporal/entity dependence caveats).
- [x] Training manifest with source/canonical hashes, class counts, feature/schema contract, split boundaries, model parameters, package versions, seed, costs and bootstrap settings.
- [x] Per-model sigmoid-calibrated fraud probabilities fitted on a dedicated partition; validation-only threshold selection and held-out Brier/log-loss/reliability diagnostics.
- [x] Optional final-test entity-cluster percentile bootstrap, stratified by observed entity label composition and recorded in the training manifest; explicitly does not enforce entity-disjoint partitions or time dependence.
- [x] Optional purged chronological entity-disjoint train/calibration/validation/test partitions; entities spanning a boundary are dropped and row/entity counts are recorded in the training manifest.
- [ ] Time-block uncertainty estimates and longer-period independent holdouts.

## Milestone 2 — Near-real-time local simulation

- [x] Single-event scoring API and synthetic producer.
- [x] Event persistence, risk tiers and investigation-case creation.
- [x] Server-Sent Events dashboard updates.
- [x] Development feature-vector adapter separated from production feature-provider contract.
- [x] Event-time and model feature-schema version in the ingestion envelope and persisted event.

## Milestone 3 — Application security baseline

- [x] Local investigator authentication with scrypt password hashes.
- [x] Role-based backend authorization and CSRF protection.
- [x] Per-producer high-entropy credentials, hashed at rest and individually revocable.
- [x] Producer-specific rate-limit identity and minimal external scoring response.
- [x] Generic API errors, upload limits, sensitive-field name denylist and security headers.
- [x] Signed model-manifest verification before production deserialization.
- [x] Gunicorn/non-root Docker deployment and CI tests, Ruff, Bandit and dependency audit.

## Milestone 4 — Tenant boundary and trusted feature contract (partially implemented)

- [x] Tenant/workspace and producer-credential data models.
- [x] Server-derived tenant/producer identity; caller cannot choose the target tenant.
- [x] Tenant-namespaced transaction references and tenant-scoped investigator reads/writes.
- [x] PostgreSQL row-level security policies for cases, transaction events and case audit events.
- [x] Transaction-local PostgreSQL tenant context in tenant-scoped application sessions.
- [x] Production rejects SQLite and PostgreSQL roles with SUPERUSER/BYPASSRLS.
- [x] Production rejects caller-supplied model-feature vectors and requires a configured feature-provider adapter.
- [x] Event-time/schema-version contract and persisted metadata.
- [x] Add a generic HTTPS+mTLS issuer REST feature provider with Ed25519-signed response verification, schema/tenant/producer/event-time binding, freshness checks and safe JSON field mapping.
- [x] Publish a versioned OpenAPI issuer contract and a read-only live sandbox smoke-test command that verifies signed provenance and exact model feature-name and schema-version parity.
- [x] Persist verified source provenance and enforce tenant/producer-scoped upstream source-record replay uniqueness.
- [x] Add OIDC/SSO investigator authorization-code flow with exact issuer/sub account linking and no automatic user provisioning.
- [x] Add OAuth2 client_credentials for producers with 15-minute hashed opaque access tokens, transactions:write scope, token revocation and parent-client revocation.
- [ ] Connect the generic issuer adapter to a real issuer/processor sandbox; validate data definitions, signature-key exchange, field semantics and training-serving parity.
- [x] Exercise PostgreSQL 16 RLS in CI under a non-superuser, non-BYPASSRLS database owner, including cross-tenant SELECT and rejected INSERT.
- [x] Add Alembic bootstrap migration for fresh and pre-Alembic PostgreSQL databases; PostgreSQL startup performs no DDL.
- [x] Separate migration and DML-only runtime identities; CI asserts runtime has no schema CREATE or protected-table ownership privileges.
- [x] Add PostgreSQL 16 CI backup/restore round-trip and rerun tenant RLS integration against the restored database.
- [x] PostgreSQL 16 CI physical base backup plus archived-WAL point-in-time restore; verifies the pre-target/post-target boundary, promotion out of recovery and CI-local restore duration.
- [ ] Validate production backup encryption, off-host/immutable retention, continuous WAL shipping, restore drills, failover and deployment-specific RTO/RPO.

## Milestone 5 — Durable event and production operations (partially implemented)

- [x] Tenant-scoped transactional outbox committed atomically with scored events/cases.
- [x] Separate Redis Streams publisher worker with leased claims, exponential retry and publisher dead-letter stream.
- [x] Extend PostgreSQL RLS and CI checks to the outbox table.
- [x] Redis Streams consumer groups with stale pending-message reclaim and ACK-after-commit.
- [x] Tenant-scoped database idempotency receipts; duplicate and tampered stream-message detection.
- [x] Configurable consumer delivery ceiling and consumer-side dead-letter stream.
- [x] Provide a reusable signed HTTPS webhook event handler with HMAC-SHA256, TLS verification, bounded timeouts, redirect refusal and stable event-ID idempotency headers.
- [ ] Install a domain-specific production handler/receiver and verify every external side effect uses event-ID idempotency.
- [x] Per-tenant outbox high-water backpressure with retryable HTTP 503 responses and an indexed queue-depth query.
- [x] Security-admin-only tenant operations summary with pending/processing/dead counts, oldest unpublished age, Redis stream depth, consumer-group pending counts and DLQ lengths.
- [x] Disable persistent SSE on production web workers and use bounded five-second tenant polling; retain SSE for local development.
- [x] Remove automatic Redis Stream/DLQ trimming so unacknowledged records are not discarded by MAXLEN policies.
- [x] Bounded consumer-group pending-age sampling (messages idle for at least five minutes) and security-admin alert codes for outbox saturation, dead rows, broker failure, DLQ growth and stalled consumers.
- [x] Guarded single-record replay from publisher and consumer DLQs, with envelope and persisted-outbox validation.
- [x] Real Redis 7.4 CI integration for consumer-group pending/reclaim/ACK semantics, forced client-socket disconnect and reconnect through a half-open breaker, and outbox-to-consumer duplicate-delivery idempotency. Add a spawned consumer-process crash after database commit but before XACK, followed by real XAUTOCLAIM recovery, receipt deduplication, single durable side effect and final ACK. Also force a publisher-process crash after Redis XADD but before the outbox published-state commit, then verify lease reclaim, stable-ID duplicate publication and consumer deduplication.
- [x] Three-Sentinel 2-of-3 quorum, application recovery and former-primary rejoin: CI #951 stops one Sentinel, shuts down the real primary, proves the remaining two promote the replica, exercises recovery through the shared production broker factory, restarts the former primary, verifies it rejoins as a synchronized replica, and confirms replication from the promoted master. [CI evidence](https://github.com/delulu-Subh/FraudLens/actions/runs/53274406675).
- [x] Verify automatic rejoin of the failed primary after promotion: CI #938 restarts the former primary, confirms it reports the promoted primary as master with `role=slave` and `master_link_status=up`, then confirms a value written on the promoted primary replicates to the rejoined node. [CI evidence](https://github.com/delulu-Subh/FraudLens/actions/runs/53266107905).
- [x] Wire publisher, consumer and DLQ replay CLI paths through the shared broker factory. It supports direct Redis and Sentinel master discovery, with separate TLS/ACL configuration for Sentinel control-plane and Redis data-node connections; CI #951 validates the same factory through live Sentinel promotion/rejoin and authenticated TLS/ACL connections.
- [x] Live TLS/ACL Sentinel CI: CI #951 provisions TLS-only Redis primary/replica and three TLS Sentinel peers with a disposable CA, separate data-plane and Sentinel ACL identities, disabled default users, explicit hostname verification and live broker operations; unauthenticated Sentinel and data clients are rejected. This validates TLS server authentication plus ACL authentication, not mutual TLS. [CI evidence](https://github.com/delulu-Subh/FraudLens/actions/runs/53274406675).
- [x] Isolated live-primary Redis network-partition CI: firewall the running old primary away from its replica and all Sentinels, enforce `min-replicas-to-write` fencing, prove stale writes are rejected, promote the replica, refresh a cached Sentinel client after the explicit `NOREPLICAS` response, and verify former-primary rejoin/replication. This is a single-host fault-injection test, not multi-AZ evidence.
- [ ] Production broker failover/retention automation, Sentinel quorum across independent failure domains, network-partition validation on the deployed topology, and deployment-specific RTO/RPO evidence.
- [x] Reference monitoring webhook receiver with freshness-bounded HMAC verification, bounded JSON parsing, durable PostgreSQL/SQLite idempotency receipts and replay/conflict handling.
- [ ] Provision the production monitoring schedule, webhook receiver and on-call routing; validate delivery, deduplication and response procedures.
- [x] Documented operator-controlled single-record replay for publisher and consumer DLQs, including validation and duplicate-delivery caveats.
- [x] Add deterministic half-open recovery tests for Redis Streams publisher and consumer workers, plus spawned-process verification that issuer and broker circuit-breaker state is process-local. The issuer REST adapter has a thread-safe, per-process availability breaker for transport failures, HTTP 429 and HTTP 5xx.
- [ ] Online/offline feature store, trusted entity history and cold-start policies.
- [x] Signed content-addressed model registry, independent registration/approval separation, approved-only promotion, prior-version rollback and hash-chained governance history.
- [x] Controlled champion/challenger shadow scoring and same-event, latest-revision matured-label comparison.
- [x] Evidence-backed, human-approved promotion gate with a 500-label minimum, class-count floor, paired-coverage floor, calibrated-metric checks, 14-day evidence expiry and an independent operator requirement; enforced in the service and database.
- [x] Direct-SQL bootstrap guard requiring signed held-out AP, ROC-AUC, Brier and log-loss metrics; rollback restricted to an approved target previously deployed in the same environment with a live predecessor.
- [ ] Tenant-specific model routing.
- [x] Append-only adjudicated label revisions and delayed-label cohort evaluation.
- [x] Read-only matured-label drift monitoring across eight non-overlapping UTC cohorts, with a three-cohort baseline, latest-label revisions, sample sufficiency checks, advisory AP/Brier/prevalence/coverage alerts, and tenant-scoped API/CLI access.
- [x] Durable SHA-256 monitoring-run snapshots, deduplicated alert incidents, append-only lifecycle events, and audited platform-operator acknowledgement/resolution records.
- [x] Scheduled all-active-tenant monitoring runner and opt-in HMAC-signed HTTPS webhook outbox with lease claims, bounded retries and dead-letter state.
- [x] Platform-only investigator dashboard for tenant-scoped drift incidents, immutable report inspection, lifecycle history and rationale-backed acknowledgement/resolution.
- [ ] Configure and exercise the production cron service, external receiver, idempotency store and on-call response.
- [ ] Broader feedback governance and governed retraining from adjudicated outcomes.
- [ ] External immutable audit replication, production backup retention and disaster-recovery verification.
- [x] Bounded paced ingestion load harness with optional target RPS, explicit max in-flight requests, schedule-lag and p50/p95/p99 response-latency reporting; no retries and synthetic/anonymized payload safeguards.
- [ ] p50/p95/p99 latency, concurrency, sustained load and failure-recovery evidence at production-like network and deployment scale.
- [x] Engineering threat model with explicit trust boundaries, implemented controls and residual-risk register.
- [x] CI container image build, CycloneDX SBOM generation and Trivy HIGH/CRITICAL scanning with retained artifacts.
- [x] CodeQL security-extended analysis for Python, JavaScript and GitHub Actions, with SARIF uploaded to code scanning and retained for 90 days; alert triage remains a reviewer task.
- [x] Pin every GitHub Actions dependency to an immutable commit SHA in CI and CodeQL workflows.
- [x] Schedule weekly Dependabot version-update PRs for pip and GitHub Actions.
- [x] Synthetic issuer-adapter concurrency benchmark: 192 signed responses across 12 threads, per-thread session verification, and p50/p95/p99/throughput reporting; does not substitute for partner or production-network load evidence.
- [x] Latest full CI checkpoint (#982, 2027-01-02, application/workflow baseline commit `d50510e45b61d1f50055896713a815a36d8be34a`): all 11 jobs passed. Python 3.11/3.12/3.13 each reported 309 passed and 11 skipped; Ruff, Bandit and pip-audit passed. Bandit records the narrow B105 suppression for the OAuth2 `Bearer` token-type protocol value; the actual random access token is stored only as a hash. PostgreSQL migration/RLS, logical backup/restore, physical base-backup plus archived-WAL PITR, Redis Streams publisher/consumer crash and idempotency tests, Sentinel quorum failover/rejoin, TLS/ACL, live-primary network-partition fencing, AOF crash recovery, production image build, non-root smoke test, CycloneDX SBOM, strict Trivy HIGH/CRITICAL scan and SBOM-file Sigstore provenance attestation all passed. [CI evidence](https://github.com/delulu-Subh/FraudLens/actions/runs/53305833678). Container and SBOM-provenance artifacts are retained for 90 days. CodeQL run #6 also passed Python, JavaScript and Actions analysis and retained SARIF reports: [CodeQL evidence](https://github.com/delulu-Subh/FraudLens/actions/runs/53305833682). CI/SAST evidence is not independent or production certification.
- [ ] Independent penetration test and deployment-specific security review.

## Portfolio acceptance criteria

A hiring reviewer should be able to clone the repository, install it, generate smoke-test data, run unit tests, train the baselines, inspect the evaluation report, score a holdout file, and launch the local investigator UI. Evidence should include reproducible benchmark results, rare-event metrics, capacity/cost sensitivity, an adversarial experiment, drift behaviour, model limitations, a security threat model and a short recorded walkthrough.
