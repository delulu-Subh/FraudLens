# Security policy

FraudLens is a prototype/research platform. It is not approved for production payment authorization, live cardholder data, or automated decline decisions.

## Current baseline

The web workspace requires a local account with a role; passwords are stored using Werkzeug's scrypt hash. State-changing browser forms use CSRF protection. Transaction ingestion requires a configured bearer token. Rate limiting is enabled, CSV uploads have size/row/column ceilings, prohibited payment/authentication field names are rejected in training/scoring inputs, batch case records retain only declared model features plus a separate transaction reference, external errors are generic, response security headers are set, and production configuration fails closed without a strong session secret, API token, shared rate-limit storage and an Ed25519 model verification key.

Production serving uses Gunicorn under a non-root container account. Production model loading verifies a detached Ed25519-signed manifest and artifact hash before joblib deserialization. SQLite/PostgreSQL audit tables have append-only triggers where supported, and audit events are linked through a SHA-256 integrity chain. The chain is tamper-evident, not an independent immutable archive.

## Remaining material limitations

- Local account authentication is a baseline, not OIDC/SSO. Machine ingestion uses one configured bearer token, not per-producer identity, token rotation, scoped OAuth credentials or mutual TLS.
- The ingestion API still accepts client-supplied model features. It does not prove source provenance or create trusted issuer-side features.
- The runtime remains a synchronous, single-process scoring workflow with SQLite-compatible persistence and polling-based SSE. It has no durable broker, queue backpressure, multi-tenant isolation or production concurrency proof.
- PostgreSQL schema evolution, least-privilege database roles, external immutable audit replication, encryption/retention workflows and restore exercises remain incomplete.
- Model signing protects artifact origin/integrity but does not make joblib safe for arbitrary artifacts. Production deserialization now consumes the exact in-memory bytes verified by the signature to avoid a file-replacement race. Private signing keys must remain offline; only the public key should be deployed.
- No live penetration test, load test, issuer-data validation or regulatory assessment has been performed.

## Safe-use rules

Do not submit PAN, CVV/CVC, PIN, magnetic-stripe data, authentication secrets or unnecessary personal information. Use anonymized and appropriately licensed datasets only. Do not expose the application to the public internet until remaining security work and independent testing are complete.

Report vulnerabilities privately to the repository owner through GitHub's private vulnerability reporting mechanism when available. Do not publish exploit details before a fix is available.
