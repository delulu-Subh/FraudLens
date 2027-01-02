# FraudLens security threat model

**Status:** engineering threat model for the repository implementation. It is not a penetration-test report, compliance attestation, production approval or substitute for a deployment-specific assessment.

## Scope and security objectives

FraudLens accepts transaction references from registered producers, resolves canonical features through a trusted provider, scores transactions, persists investigation cases and audit events, and publishes notification events through a Redis Streams outbox/consumer pipeline. Investigators authenticate to a tenant-scoped workspace.

Security objectives:

1. Preserve confidentiality and integrity across tenant boundaries.
2. Authenticate producer and investigator identities and make credentials revocable.
3. Prevent producer-controlled model features, transaction identity or source metadata from being treated as trusted facts.
4. Preserve transaction, source-provenance and case-review lineage.
5. Deliver downstream events with explicit at-least-once semantics and idempotent database processing.
6. Fail closed when production database, TLS, model-signature or identity configuration is incomplete.

Out of scope: payment authorization, automated declines, card-network connectivity, live PAN/CVV processing, issuer settlement, and regulatory certification. FraudLens is a prototype/research platform and requires human review.

## Data assets and trust boundaries

| Asset | Security requirement |
|---|---|
| Producer client secrets and access tokens | High entropy, secret once, hash at rest, scoped and revocable |
| Investigator session and OIDC identity | Verified issuer, immutable subject binding, CSRF protection, secure session cookies |
| Transaction envelope | Treat all producer input as untrusted; validate IDs, time, schema and size |
| Issuer facts and provenance | Verify upstream signature, key ID, identity bindings, freshness and schema |
| Model bundle and signing keys | Verify signed artifact before deserialization; protect private signing key offline |
| Cases, transaction events and audit chain | Tenant filtering, PostgreSQL RLS, append-only event/audit controls |
| Outbox and consumer receipts | Atomic transaction with scoring/handler database effects, tenant RLS, stable identifiers |
| Redis Streams | TLS in production, access restricted to workers, explicit retention and DLQ operations |

Trust boundaries:

- External producer to public ingestion/OAuth endpoints.
- Browser/investigator to Flask session and OIDC callback.
- Flask application to PostgreSQL runtime role.
- Migration job to PostgreSQL schema-owner/migration role.
- Flask application to issuer/processor adapter over HTTPS+mTLS.
- Outbox publisher to Redis Streams broker.
- Redis consumer to installed domain-handler plugin and its downstream systems.
- Model build/signing environment to deployed model artifact and verification key.

## Threat scenarios and controls

| Threat | Implemented controls | Residual risk / required validation |
|---|---|---|
| Producer for tenant A supplies tenant B ID or reuses a transaction reference | Tenant/producer identity is resolved server-side; references are namespaced; investigator queries are tenant-filtered; PostgreSQL forced RLS covers protected data | Test every new query and background job under the restricted runtime role. DBA/table-owner actions can change policies. |
| Stolen producer client secret or bearer token | Client secret is issued once and hashed; production uses a short-lived transactions:write token; token and parent credential revocation; request rate limiting | Secret delivery, storage, rotation and endpoint exposure are deployment responsibilities. Producer mTLS identity is not implemented. |
| Unlinked/forged investigator identity or open redirect | OIDC discovery/authorization-code flow; nonce/state; exact issuer + immutable sub lookup; no automatic account creation; safe relative redirect target; local-password route disabled when SSO is active | Configure and test the actual IdP tenant, allowed redirect URI, signing algorithms, key rotation, MFA and conditional access. Test callback/session behavior through a staging IdP. |
| Producer supplies a fabricated score vector or source facts | Production rejects producer features/facts; provider output must match the exact model schema; bundled adapter fetches upstream records | A custom installed provider is trusted server code. Review it as part of deployment, test online/offline parity and validate business-field meaning with the issuer. |
| Issuer response is forged, stale or replayed | mTLS and CA verification; Ed25519 response signature and key ID; canonical JSON; response tenant/producer/transaction/schema/time checks; freshness window; source-record uniqueness per tenant/producer | Obtain issuer keys through an authenticated channel, rotate them safely, validate the real issuer API and semantics, and test compromise/revocation procedures. A compromised issuer signing key can forge valid facts. |
| Issuer endpoint is abused for SSRF or credential exfiltration | Base URL is operator configuration, must be HTTPS, disallows embedded credentials/query/fragment; redirects disabled; requests use mTLS and bounded timeout/body | Restrict egress with network policy to known issuer hosts, use DNS/firewall allowlists and monitor outbound requests. Application-level URL checks do not replace network egress controls. |
| Model artifact substituted or tampered with | Ed25519-signed manifest and artifact digest verification before deserialization; production requires public key | Protect signing private key, build provenance and release approvals. A compromised signing key or trusted build pipeline can authorize malicious artifacts. |
| Adaptive or perturbed transaction features change model ranking/threshold decisions | Fixed-model synthetic robustness audit measures score drift, rank correlation, threshold flips and metric deltas under IQR noise, tail clipping, feature permutation and median ablation | Synthetic transformations do not cover adaptive attackers or feature-provider compromise; labels are held fixed for sensitivity only. Use independent, time-separated, entity-aware holdouts and adversarial review; do not interpret this diagnostic as a robustness proof. |
| Audit/event history altered | Append-only triggers and hash chain; PostgreSQL RLS; tenant-scoped access | Hash chain is tamper-evident, not an immutable archive. Database owners can change schema/policies or rebuild storage. Replicate signed audit checkpoints to independently administered immutable storage. |
| Broker unavailable or publisher crashes | PostgreSQL transactional outbox, leased claims, stable UUID, retry backoff and publisher DLQ | Publisher is at-least-once. Configure broker persistence/replication, retention, monitoring, capacity and restore procedures. |
| Worker crashes after handler commit but before Redis ACK | Receipt is committed in the same DB transaction as handler database effects; receipt is keyed by tenant + logical consumer group + stable event UUID; duplicates are skipped on reclaim | External HTTP/email/queue effects are not transactionally coupled to PostgreSQL. Use the stable event UUID as the downstream idempotency key or create another transactional outbox. |
| Poison or repeatedly failing stream messages | Envelope validation, stale pending reclaim, delivery ceiling and consumer DLQ; ACK happens only after receipt commit or successful DLQ write. The security-admin operations endpoint reports DLQ growth and bounded samples of messages pending for at least five minutes; explicit single-record replay is implemented for both DLQs. | Route alert codes to an operator/on-call system, define review ownership and retention/cleanup policies, and exercise replay in a staging broker. DLQ contents can include original stream fields; keep broker access restricted. |
| Malicious upload or request-based resource exhaustion | Request size, CSV row/column limits, field denylist, rate limits and bounded issuer responses | Perform workload-specific load tests, set reverse-proxy limits, configure connection/concurrency pools and monitor resource saturation. Name denylist is not DLP. |
| Runtime role bypasses tenant isolation or changes schema | Separate migration/runtime DB roles; production rejects SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB, public-schema CREATE and protected-table ownership/membership | Verify grants/ownership in each deployed database after migration. The migration identity and DB administrator remain privileged principals. |

## Important implementation semantics

### Authentication

In production, producer client secrets are credentials for the OAuth2 client-credentials endpoint only. The ingestion route accepts an unexpired access token with transactions:write. Token lifetime is 900 seconds. Revoking the parent producer credential invalidates its access tokens.

OIDC links an existing investigator account to the exact configured issuer and subject. Email addresses are not used as account identity. Once OIDC is enabled, local password sign-in is disabled.

### Source provenance

The bundled issuer adapter expects an issuer-defined HTTPS GET contract. The issuer signs the complete response envelope excluding the signature field using Ed25519 over canonical JSON. FraudLens validates the signature/key ID and binds the record to the authenticated tenant/producer, client transaction reference, event time and model feature-schema version. A unique index prevents replaying one source record under a different transaction ID for the same tenant/producer.

This contract has automated synthetic tests; no named issuer/processor integration has been independently validated.

### Event processing

Scoring, case/audit creation and outbox insertion commit atomically. Publisher delivery is at-least-once. Consumer receipts are unique on (tenant_id, consumer_group, event_id), allowing separate worker processes in one group to share idempotency while independent groups each consume the event. The Redis-generated stream-entry ID is distinct from the stable outbox UUID.

A consumer handler executes inside the same PostgreSQL transaction as its receipt. If it raises, both receipt and database-local handler changes roll back and the Redis message remains pending. An external side effect cannot be made exactly-once by this DB transaction; downstream idempotency is mandatory.

The bundled `fraudlens.webhook_handler:create_webhook_event_handler` adapter signs a compact event envelope with HMAC-SHA256 over HTTPS, sends the stable event UUID as `Idempotency-Key`, disables redirects and applies bounded timeouts. The receiver must verify the HMAC, durably deduplicate the key and make its own side effect idempotent; this generic sink does not replace issuer-specific or case-management business logic.

## Container image security

The production Dockerfile is built in CI; a CycloneDX SBOM is generated with Syft, the image is scanned with Trivy at HIGH and CRITICAL severities, and the runtime smoke test verifies non-root execution. The scanner does not suppress findings without fixed versions. SBOM, raw Trivy JSON and a Sigstore-signed provenance bundle for the SBOM file are retained for 90 days. The provenance subject is the SBOM file; it is not an OCI image attestation or proof of SBOM completeness.

The latest fully green container-security job is CI run #982 on candidate baseline commit `d50510e45b61d1f50055896713a815a36d8be34a`: https://github.com/delulu-Subh/FraudLens/actions/runs/53305833678. The built Docker image ID is `sha256:e7782231e2a21170bac485571035ae67bd58324e9a4e6ef8d44592e970b8100e`. The SBOM subject digest is `sha256:79224c0be3b0f81b5f06a4fe6386fd66d40f915b15b6e2849dd748a09f326964`; the Sigstore Rekor entry is https://search.sigstore.dev?logIndex=4701680619 and the repository attestation is https://github.com/delulu-Subh/FraudLens/attestations/90116489. The `fraudlens-sbom-provenance` artifact is ID `18469352592`, ZIP digest `sha256:27b35d3832b5392c1d1c3ecc58d03a7c9e1cee7a274f5d43ecd8833a262cf9ee`. The `fraudlens-container-security` artifact is ID `18469765410`, ZIP digest `sha256:3f7f242f7d10c942cda63aa0686109f3b1fc9604f4e36cb68320dfe118b85800`. Both expire 2027-04-02T13:46:02Z. See `docs/CONTAINER_SECURITY.md` for verification instructions and complete retention details.

GitHub Actions in CI and CodeQL are pinned to immutable commit SHAs. CodeQL security-extended scans Python, JavaScript and Actions; SARIF uploads and 90-day report artifacts are produced. These jobs confirm analysis and report processing, not that the alert queue is empty. Findings must be triaged, assigned and resolved or explicitly risk-accepted with justification.

Weekly Dependabot version-update PRs are configured for pip and GitHub Actions. This does not by itself enable repository-level Dependabot security alerts, dependency graph, secret scanning or push protection; those settings require owner-side verification.

## Verification evidence

Latest full CI checkpoint: run #982 on 2027-01-02, candidate baseline commit `d50510e45b61d1f50055896713a815a36d8be34a`:
https://github.com/delulu-Subh/FraudLens/actions/runs/53305833678

All 11 of 11 jobs completed successfully:

- Python 3.11, 3.12 and 3.13: 309 passed and 11 skipped per version. Ruff passed. Bandit completed; the narrow B105 suppression marks the OAuth2 `"token_type": "Bearer"` response metadata, not a credential. The opaque access token is generated using a cryptographically secure random source and only its SHA-256 digest is stored. `pip-audit --skip-editable` reported no known Python-package vulnerabilities in each matrix.
- PostgreSQL 16 migrations/RLS/backup: migration and restricted runtime identities, tenant RLS and privilege-boundary tests, logical backup/restore and restored-database tenant-isolation checks passed.
- PostgreSQL physical PITR: physical base backup and archived-WAL recovery passed; the pre-target marker was restored once and the post-target marker was excluded. CI-local restore measurement was not used as a production RTO or RPO.
- Redis Streams: publisher/consumer recovery, durable idempotency and both publisher and consumer process-crash windows passed.
- Redis Sentinel failover: 2-of-3 quorum promotion, application-client recovery and former-primary rejoin/replication passed.
- Redis Sentinel TLS/ACL: TLS server authentication, hostname verification and distinct ACL identities passed. Mutual-TLS client authentication is not demonstrated.
- Redis live-primary network partition: `min-replicas-to-write` rejected stale writes with `NOREPLICAS`; Sentinel promoted the replica, the cached Sentinel-managed client recovered, and the former primary rejoined and replicated after healing. Single-host fault injection only.
- Redis AOF crash recovery: forced process termination and restart with the same durable volume passed.
- Container security: production image build, non-root runtime import smoke test, CycloneDX SBOM generation and strict Trivy HIGH/CRITICAL scan passed. SBOM-file Sigstore build-provenance attestation was signed and published to Rekor and the repository.

CodeQL run #6 completed all three security-extended targets (Python, JavaScript and GitHub Actions) and uploaded SARIF: https://github.com/delulu-Subh/FraudLens/actions/runs/53305833682. The reports are retained as 90-day artifacts. Analysis/upload success is not a clean-alert assertion; reviewers must inspect the CodeQL alert queue and SARIF reports.

The candidate additionally supports opt-in purged chronological entity-disjoint train/calibration/validation/test partitions. The new tests prove that observed entity IDs do not cross partitions, crossing entities are purged, and counts are persisted in the training manifest. This is not time-block uncertainty estimation or longer-period independent validation.

CI evidence is not equivalent to a production penetration test, issuer security review, performance certification, multi-region failover exercise, or compliance assessment.

## Required pre-production security gates

- [ ] Integrate a real issuer/processor sandbox and independently approve the feature dictionary, response signatures, key rotation, source lineage and freshness policy.
- [ ] Configure a production OIDC tenant; verify MFA, conditional access, redirect URI restrictions, logout/session lifetime, key rollover and user deprovisioning.
- [ ] Complete producer/client-secret rotation and broker/database secret-manager procedures.
- [ ] Install and review a concrete event handler; prove downstream side effects use the stable event UUID as an idempotency key.
- [ ] Restrict network egress to approved issuer, IdP, database and broker endpoints.
- [x] Expose security-admin alert codes for outbox backpressure/dead rows, broker unavailability, publisher/consumer DLQ growth and sampled consumer messages idle for at least five minutes.
- [ ] Route those alerts, plus auth failures, cross-tenant denials and issuer-provider failures, to an external monitoring/on-call system.
- [ ] Define and exercise production Redis persistence/retention, outbox and receipt cleanup, DLQ retention/replay, encrypted off-host/immutable database and WAL retention, archive-gap monitoring, scheduled restore drills, and deployment-specific RPO/RTO. CI has validated a local physical base-backup plus archived-WAL PITR mechanism only.
- [ ] Pin the validated Wolfi base-image digests for a release candidate and retain a fresh Trivy report for that exact image; the current branch checkpoint passed the HIGH/CRITICAL gate.
- [ ] Run staging concurrency, tail-latency, chaos/failure-recovery and independent penetration tests.
- [ ] Obtain model-risk, privacy, data-retention and regulatory reviews before any regulated production deployment.
- [ ] Triage CodeQL SARIF findings and Bandit `nosec` annotations; record severity, owner, remediation or time-bounded risk acceptance before merge/release.
- [ ] Verify `main` branch protection directly in repository settings: required pull-request approval, required CI and CodeQL checks, dismissal of stale approvals, conversation resolution, and restrictions on force-push and branch deletion. No repository rulesets were returned by the Rulesets API at the evidence date; classic branch protection could not be independently verified through the available review connection.
- [ ] Verify repository dependency graph, Dependabot security alerts/updates, secret scanning and push protection settings; the committed Dependabot file configures version-update PRs only.
