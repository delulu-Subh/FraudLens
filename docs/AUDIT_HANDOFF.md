# Independent security and engineering review handoff

**Evidence date:** 2027-01-02  
**Repository:** delulu-Subh/FraudLens  
**Review candidate:** feat/p0-security-remediation  
**Candidate commit:** fd9b84c34106a253192f72431f27f21532f03359  
**Pull request:** [#2 — open, draft, unmerged](https://github.com/delulu-Subh/FraudLens/pull/2)

## Review status and scope

This document indexes repository evidence for an independent reviewer. It is not an audit opinion, penetration-test result, certification, production-readiness assertion or authorization to process live payment data. The candidate remains on a feature branch; the pull request has not been merged into main.

FraudLens is a prototype/research fraud-scoring and investigation platform. It does not authorize payments, connect to a card network, settle transactions or automatically decline transactions. Human investigation remains required.

## Latest automated evidence

[GitHub Actions run #975](https://github.com/delulu-Subh/FraudLens/actions/runs/53282080236) ran on the candidate commit on 2027-01-02. **All 11 of 11 jobs completed successfully.**

| Area | Verified in CI | Boundary of the evidence |
|---|---|---|
| Python test matrix | Python 3.11, 3.12 and 3.13 each: 306 passed, 11 skipped. Ruff passed. Bandit completed. pip-audit reported no known Python-package vulnerabilities. | Skipped tests are not passes. pip-audit does not scan OS packages. Bandit logs B105 nosec annotation notices in src/fraudlens/storage.py around lines 1415–1418; review the suppressions. |
| PostgreSQL 16 | Separate migration and restricted runtime identities, migration/RLS/privilege checks, logical backup/restore and tenant-isolation checks against the restored database passed. | Does not validate a managed production database, encryption/key custody, off-host retention or production failover. |
| PostgreSQL PITR | Physical pg_basebackup, WAL archiving and point-in-time recovery passed. The pre-target marker was present once; the post-target marker was absent; the recovered cluster left recovery mode. The CI-local restore measurement was one second. | One-runner Docker test only. The one-second measurement is not a production RTO or RPO. Does not prove off-host/immutable backup, archive-gap alerting or restore operations under host/volume loss. |
| Redis Streams | Real Redis 7.4 publisher/consumer integration, pending/reclaim/ACK behavior, durable idempotency and publisher/consumer process-crash windows passed. | Delivery remains at-least-once. External effects require receiver-side durable idempotency. |
| Redis Sentinel failover | Three Sentinel peers, 2-of-3 quorum, promotion, application-client recovery and former-primary rejoin/replication passed. | Single Docker host/network; not independent AZ/region quorum or a production SLA. |
| Redis TLS/ACL | TLS-only Redis and Sentinel endpoints, hostname verification, distinct ACL identities and rejection of unauthenticated clients passed. | TLS server authentication plus ACLs; mutual-TLS client identity is not implemented by this test. |
| Redis network partition | Live old primary was isolated from its replica/Sentinel peers; min-replicas-to-write rejected stale writes with NOREPLICAS; Sentinel promoted the replica; a cached client recovered; the former primary rejoined and replicated after healing. | Single-host firewall fault injection. Does not model all asymmetric, multi-host or cross-zone partitions. |
| Redis AOF | Forced Redis process termination and restart against the same persistent volume recovered the stream/group/pending state. | Same volume and host; not volume loss, disk loss or off-site recovery. |
| Container security | Pinned base-image digest guard, production image build, non-root runtime import smoke test, CycloneDX SBOM generation and strict Trivy HIGH/CRITICAL scan passed. | Point-in-time scan of one built image. No signed SBOM/provenance attestation or formal release-promotion policy is established by this CI job. |

### Container artifact

The run retained the fraudlens-container-security artifact:

- Artifact ID: 18458753429
- SHA-256 digest: 9f83713cb210e7761536b922c9d603232faaf85e187dbd2bb6a34e4769e1256a
- Size: 201,387 bytes
- Contents: fraudlens-sbom.cdx.json and fraudlens-trivy.json
- Expires: **2027-01-16 10:09:26 UTC**
- [Open run and download artifact](https://github.com/delulu-Subh/FraudLens/actions/runs/53282080236)

Download the artifact before expiry and preserve it in the review record. The artifact is a workflow attachment, not a cryptographically signed statement from an independent party.

## Repository control map

| Review topic | Primary evidence |
|---|---|
| Tenant isolation, RLS and role separation | src/fraudlens/storage.py, migrations/, tests/test_postgres_tenant_rls.py, PostgreSQL job in [run #975](https://github.com/delulu-Subh/FraudLens/actions/runs/53282080236) |
| Producer/investigator identity | src/fraudlens/security.py, src/fraudlens/web/, OIDC and OAuth2 tests |
| Trusted source provenance | src/fraudlens/feature_provider.py, docs/contracts/issuer-feature-provider.openapi.yaml, docs/ISSUER_SANDBOX_INTEGRATION.md |
| Signed model registry and deployment governance | model registry/governance modules, migrations, governance tests and model governance docs |
| Outbox, consumer receipts and DLQs | src/fraudlens/outbox.py, src/fraudlens/stream_consumer.py, Redis integration tests and docs/REALTIME_RUNBOOK.md |
| Monitoring and notification history | src/fraudlens/model_monitoring.py, src/fraudlens/monitoring_notifications.py, src/fraudlens/monitoring_receiver.py |
| Security threats and residual risks | docs/THREAT_MODEL.md and SECURITY.md |
| Build and dependency evidence | Dockerfile, .github/workflows/ci.yml, docs/CONTAINER_SECURITY.md, the run #975 artifact above |

Reviewers should inspect source and migration code directly; the table is a navigation aid, not proof that each control is sufficient.

## External validation required before production use

These items cannot be truthfully closed by repository-only CI:

1. **Issuer/processor integration:** obtain real sandbox access, credentials, client certificates, CA chain and signing keys; validate provider identity, field semantics, schema parity, key rotation/revocation, freshness and replay behavior using provider-issued synthetic test records.
2. **Identity provider:** configure a real OIDC tenant and validate redirect URI restrictions, MFA/conditional access, signing-key rollover, session/logout policy, account lifecycle and deprovisioning.
3. **Downstream business handling:** install a domain-specific handler and receiver; verify HMAC, stable event-ID idempotency and durable deduplication before every external side effect. Exercise retries and duplicate delivery in the receiver's actual environment.
4. **Secrets and key custody:** validate production secret-manager integration, rotation, revocation, access review, recovery and separation of duties for database, Redis, OIDC, issuer and model-signing keys.
5. **Production database recovery:** provision encrypted off-host/immutable base backups and continuous WAL archives, monitor gaps, protect archive credentials, and run scheduled restore drills on the real storage topology. Set and demonstrate approved RPO/RTO.
6. **Production broker resilience:** place Sentinel quorum across independent failure domains, validate network policy and split-brain behavior on the deployed topology, define persistence/retention and DLQ operations, and measure detection/promotion/client-recovery times.
7. **Operations:** deploy the monitoring schedule and notification receiver, route alerts to an owned on-call process, test escalation and incident acknowledgement, and set queue/backlog/latency capacity limits.
8. **Data and model risk:** validate representative issuer data, longer-period temporal holdouts, entity-disjoint evaluation where relevant, calibration under prevalence shift, label quality/delay, fairness/privacy obligations and human-review effectiveness.
9. **Independent assurance:** complete source review, penetration testing, threat-model challenge, dependency/container review, privacy and applicable regulatory assessment. Record findings, severity, owners, remediation, retest evidence and accepted residual risks.

## Reviewer questions to answer

- Are tenant identity and all tenant-scoped reads/writes enforced at the database boundary as well as the application layer?
- Can runtime identities alter schema, disable RLS, read another tenant's data or modify audit/governance history?
- Are credential, model-signing and issuer keys protected and rotated independently of the application?
- Does the event pipeline preserve intended at-least-once semantics through crashes, retries, DLQ replay and downstream receiver behavior?
- Does the deployed Redis and PostgreSQL topology match the failure assumptions tested in CI?
- Are model metrics and decision thresholds justified by the actual fraud population, review capacity and cost function?
- Are audit records exported to storage that administrators of the application/database cannot silently rewrite?
- Which residual risks are accepted, by whom, for what period and with what compensating controls?

## Safe-use boundary

Do not use live PAN, CVV/CVC, PIN, magnetic-stripe data or payment-authentication secrets. Do not connect this candidate to live payment authorization or automate declines. Keep the application in a synthetic/anonymized test environment until the external gates above are completed and formally approved.
