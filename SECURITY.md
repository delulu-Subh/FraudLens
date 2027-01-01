# Security policy

FraudLens is a prototype/research platform. It is not approved for production payment authorization, live cardholder data, or automated decline decisions.

## Current security baseline

- Investigator users have pre-provisioned local accounts, scrypt password hashes, backend role checks, CSRF-protected browser mutations and login throttling. Optional production OIDC SSO uses Authlib discovery/authorization-code flow; users are matched only by the exact configured issuer and immutable sub, and local-password login is disabled when OIDC is configured.
- Each transaction producer receives its own high-entropy OAuth client credential. Only the client-secret SHA-256 digest is stored; production uses the client_credentials grant to issue 15-minute opaque scoped access tokens whose hashes are also stored. Token revocation and parent-client revocation are supported; production ingestion rejects the long-lived client secret. Rate limits are keyed by the authenticated producer identity.
- Producer identity determines tenant and producer IDs server-side. Transaction references are namespaced by tenant and producer, so client-supplied transaction IDs cannot collide across those identities.
- Case and event reads/writes have tenant filters. PostgreSQL additionally installs forced row-level security policies for cases, transaction events, case audit events and the transactional outbox. Tenant-scoped application sessions set a transaction-local PostgreSQL tenant context.
- Production refuses SQLite. PostgreSQL must use sslmode=verify-full and a trusted root certificate; TLS Redis rate-limit storage, a strong session secret, a signed model bundle and a configured \`FRAUDLENS_FEATURE_PROVIDER=module:factory\` are required.
- The ingestion contract includes an ISO-8601 event timestamp and feature-schema version. Production rejects caller-supplied model-feature vectors and facts. The bundled signed issuer adapter uses outbound mTLS, verifies Ed25519-signed source records and key IDs, checks tenant/producer/transaction/schema/event-time binding and freshness, maps a restricted JSON field map, and persists provenance. The local PCA simulator's feature-vector mode is development-only.
- CSV upload bounds, prohibited payment-authentication field-name checks, data minimization, generic API errors, security headers, signed model artifacts, append-only audit triggers and hash chaining remain in place.

## Important limitations

- OIDC configuration, issuer discovery/redirect URIs, signing keys, mTLS certificates and issuer service credentials must be provisioned and rotated by the deployment operator. The repository has not been connected to a real identity-provider tenant or named issuer/processor sandbox. Producer access tokens use OAuth2 client_credentials; producer mutual-TLS identity is not implemented.
- The bundled issuer adapter is generic and testable, but it is not a live issuer/processor integration. An operator must implement the upstream endpoint/signing contract in a real sandbox and independently validate source semantics, issuer authenticity, data lineage, replay protection, operational failures and training-serving parity.
- PostgreSQL schema changes are managed by Alembic, not application startup. Production requires a distinct migration login and DML-only runtime login; startup rejects runtime roles with SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB, public-schema CREATE, or ownership of protected tables. A database administrator must provision the role grants described in the runbook.
- PostgreSQL 16 CI creates separate migration/runtime roles, applies Alembic as the migration role, verifies RLS as the restricted runtime role, and runs a pg_dump/pg_restore round-trip before repeating the tenant-isolation test. This is automated integration evidence, not a production backup-retention/failover exercise or an independent penetration test.
- Audit hash chaining and append-only triggers are tamper-evident controls, not an independently immutable audit archive. A database owner can still change schema/policies or rebuild the database.
- Transaction scoring now writes a tenant-scoped transactional outbox record atomically with the event/case. A separate publisher worker uses bounded leases, retry backoff and a publisher dead-letter stream. A separate Redis Streams consumer-group worker reclaims stale pending entries, runs a configured handler in the same SQL transaction as a tenant-scoped receipt keyed by logical consumer group + stable outbox UUID, ACKs only after commit and dead-letters poison or repeatedly failing entries. The Redis stream-entry ID remains separate for ACK/reclaim. Delivery is at-least-once, not exactly-once; any external handler side effect must use the stable event ID as its own idempotency key. Replay/backpressure, production broker failover, a concrete domain handler and operational alerting remain deployment responsibilities. Browser SSE still polls the database.
- No independent penetration test, live issuer-data validation, performance test, regulatory assessment, SBOM promotion gate or container image scan has been completed.

## Threat model and deployment gates

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the trust boundaries, STRIDE-style threat scenarios, implemented controls, residual risks and pre-production security checklist. The threat model is engineering documentation, not an independent penetration-test report.

## Safe-use rules

Do not submit PAN, CVV/CVC, PIN, magnetic-stripe data, authentication secrets or unnecessary personal information. The field-name denylist is not a substitute for data classification or DLP. Use anonymized and appropriately licensed data only. Do not expose the application to public payment traffic until the remaining controls and independent testing are complete.

Report vulnerabilities privately to the repository owner through GitHub's private vulnerability reporting mechanism when available. Do not publish exploit details before a fix is available.
