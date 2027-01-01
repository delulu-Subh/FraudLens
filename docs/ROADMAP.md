# FraudLens engineering roadmap

FraudLens is a prototype/research platform. Roadmap checkboxes represent implemented code in the repository, not independent production certification.

## Milestone 1 — Research baseline

- [x] Supervised and anomaly-detection benchmark models.
- [x] Chronological train/validation/test workflow when a time column is available.
- [x] Validation-only threshold selection and rare-event metrics.
- [x] Investigator-budget metrics and reproducibility metadata.
- [x] Walk-forward temporal backtesting.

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
- [ ] Include and validate a real issuer/processor feature-provider adapter, source authentication and lineage.
- [ ] Add OIDC/SSO for investigators and mTLS or scoped OAuth client credentials for producer identity.
- [x] Exercise PostgreSQL 16 RLS in CI under a non-superuser, non-BYPASSRLS database owner, including cross-tenant SELECT and rejected INSERT.
- [x] Add Alembic bootstrap migration for fresh and pre-Alembic PostgreSQL databases; PostgreSQL startup performs no DDL.
- [x] Separate migration and DML-only runtime identities; CI asserts runtime has no schema CREATE or protected-table ownership privileges.
- [x] Add PostgreSQL 16 CI backup/restore round-trip and rerun tenant RLS integration against the restored database.
- [ ] Validate backup retention, point-in-time recovery, failover and restore RTO/RPO in the deployment environment.

## Milestone 5 — Durable event and production operations (not implemented)

- [x] Tenant-scoped transactional outbox committed atomically with scored events/cases.
- [x] Separate Redis Streams publisher worker with leased claims, exponential retry and publisher dead-letter stream.
- [x] Extend PostgreSQL RLS and CI checks to the outbox table.
- [ ] Consumer groups/acknowledgements, consumer idempotency store, consumer-side retries/DLQ and replay.
- [ ] Backpressure, circuit breakers, timeouts and graceful degradation.
- [ ] Online/offline feature store, trusted entity history and cold-start policies.
- [ ] Production model registry, approvals, rollback and champion/challenger deployment.
- [ ] Delayed-label reconciliation, feedback governance and concept-drift performance monitoring.
- [ ] External immutable audit replication, production backup retention and disaster-recovery verification.
- [ ] p50/p95/p99 latency, concurrency, sustained load and failure-recovery evidence.
- [ ] Independent penetration test, threat-model review, SBOM and container image scanning.

## Portfolio acceptance criteria

A hiring reviewer should be able to clone the repository, install it, generate smoke-test data, run unit tests, train the baselines, inspect the evaluation report, score a holdout file, and launch the local investigator UI. Evidence should include reproducible benchmark results, rare-event metrics, capacity/cost sensitivity, an adversarial experiment, drift behaviour, model limitations, a security threat model and a short recorded walkthrough.
