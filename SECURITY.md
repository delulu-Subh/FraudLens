# Security policy

FraudLens is a prototype/research platform. It is not approved for production payment authorization, live cardholder data, or automated decline decisions.

## Current security baseline

- Investigator users have local accounts, scrypt password hashes, backend role checks, CSRF-protected browser mutations and login throttling.
- Each transaction producer receives its own high-entropy bearer credential. Only the credential's SHA-256 digest is stored; credentials are individually revocable and rate limits are keyed by the authenticated producer identity.
- Producer identity determines tenant and producer IDs server-side. Transaction references are namespaced by tenant and producer, so client-supplied transaction IDs cannot collide across those identities.
- Case and event reads/writes have tenant filters. PostgreSQL additionally installs forced row-level security policies for cases, transaction events and case audit events. Tenant-scoped application sessions set a transaction-local PostgreSQL tenant context.
- Production refuses SQLite. PostgreSQL must use sslmode=verify-full and a trusted root certificate; TLS Redis rate-limit storage, a strong session secret, a signed model bundle and a configured \`FRAUDLENS_FEATURE_PROVIDER=module:factory\` are required.
- The ingestion contract includes an ISO-8601 event timestamp and feature-schema version. Production rejects caller-supplied model-feature vectors and facts; a configured trusted feature-provider adapter receives only the authenticated tenant/producer identity and transaction reference and must fetch canonical facts upstream. The local PCA simulator's feature-vector mode is development-only.
- CSV upload bounds, prohibited payment-authentication field-name checks, data minimization, generic API errors, security headers, signed model artifacts, append-only audit triggers and hash chaining remain in place.

## Important limitations

- Local investigator login is not OIDC/SSO. Producer authentication is a revocable opaque bearer token, not mTLS, OAuth client credentials, or a managed identity provider.
- No production issuer/processor feature-provider adapter is included. The adapter interface is enforced, but an operator must implement and independently validate the connection to trusted source systems, event authenticity, data lineage, replay protection and training-serving parity.
- PostgreSQL schema changes are managed by Alembic, not application startup. Production requires a distinct migration login and DML-only runtime login; startup rejects runtime roles with SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB, public-schema CREATE, or ownership of protected tables. A database administrator must provision the role grants described in the runbook.
- PostgreSQL 16 CI creates separate migration/runtime roles, applies Alembic as the migration role, verifies RLS as the restricted runtime role, and runs a pg_dump/pg_restore round-trip before repeating the tenant-isolation test. This is automated integration evidence, not a production backup-retention/failover exercise or an independent penetration test.
- Audit hash chaining and append-only triggers are tamper-evident controls, not an independently immutable audit archive. A database owner can still change schema/policies or rebuild the database.
- Transaction scoring now writes a tenant-scoped transactional outbox record atomically with the event/case. A separate worker publishes to Redis Streams with bounded leases, retry backoff and a publisher dead-letter stream. Delivery is at-least-once; consumer deduplication, consumer groups/acks, consumer-side retries/DLQ, replay/backpressure and production broker failover still require implementation and operator configuration. Browser SSE still polls the database.
- No independent penetration test, live issuer-data validation, performance test, regulatory assessment, SBOM promotion gate or container image scan has been completed.

## Safe-use rules

Do not submit PAN, CVV/CVC, PIN, magnetic-stripe data, authentication secrets or unnecessary personal information. The field-name denylist is not a substitute for data classification or DLP. Use anonymized and appropriately licensed data only. Do not expose the application to public payment traffic until the remaining controls and independent testing are complete.

Report vulnerabilities privately to the repository owner through GitHub's private vulnerability reporting mechanism when available. Do not publish exploit details before a fix is available.
