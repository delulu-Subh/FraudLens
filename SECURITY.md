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
- Tenant scoping and PostgreSQL RLS policies are implemented. A dedicated PostgreSQL 16 CI job passes using a non-superuser, non-BYPASSRLS database owner. It verifies cross-tenant reads and writes below the HTTP layer, including rejection of a cross-tenant INSERT. This is automated integration evidence, not an independent penetration test or a deployment-specific migration/privilege review. Production deployment still requires separate migration/runtime roles, verified backup/restore and review of database-owner privileges.
- The PostgreSQL schema changes are additive startup migrations, not a full Alembic migration history. Backups, restore exercises and least-privilege separation between migration and runtime roles remain outstanding.
- Audit hash chaining and append-only triggers are tamper-evident controls, not an independently immutable audit archive. A database owner can still change schema/policies or rebuild the database.
- The runtime remains synchronous and uses database-polled SSE. There is no durable broker, transactional outbox, worker pool, distributed retry/DLQ, online feature store, or load/recovery evidence.
- No independent penetration test, live issuer-data validation, performance test, regulatory assessment, SBOM promotion gate or container image scan has been completed.

## Safe-use rules

Do not submit PAN, CVV/CVC, PIN, magnetic-stripe data, authentication secrets or unnecessary personal information. The field-name denylist is not a substitute for data classification or DLP. Use anonymized and appropriately licensed data only. Do not expose the application to public payment traffic until the remaining controls and independent testing are complete.

Report vulnerabilities privately to the repository owner through GitHub's private vulnerability reporting mechanism when available. Do not publish exploit details before a fix is available.
