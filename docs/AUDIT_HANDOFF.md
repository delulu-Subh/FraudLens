# Independent security and engineering review handoff

**Evidence date:** 2027-01-02  
**Repository:** `delulu-Subh/FraudLens`  
**Review branch:** `feat/p0-security-remediation`  
**Candidate baseline:** `d50510e45b61d1f50055896713a815a36d8be34a`  
**Pull request:** [#2 — open, draft, unmerged](https://github.com/delulu-Subh/FraudLens/pull/2)

## Review status and scope

This document indexes repository evidence for an independent reviewer. It is not an audit opinion, penetration-test result, certification, production-readiness assertion or authorization to process live payment data. The candidate remains on a feature branch; PR #2 has not been merged into `main`.

FraudLens is a prototype/research fraud-scoring and investigation platform. It does not authorize payments, connect to a card network, settle transactions or automatically decline transactions. Human investigation remains required.

## Latest automated evidence

[GitHub Actions CI run #982](https://github.com/delulu-Subh/FraudLens/actions/runs/53305833678) ran on candidate baseline commit `d50510e45b61d1f50055896713a815a36d8be34a` on 2027-01-02. **All 11 of 11 jobs completed successfully.**

| Area | Verified in CI | Boundary of the evidence |
|---|---|---|
| Python test matrix | Python 3.11, 3.12 and 3.13 each: 309 passed, 11 skipped. Ruff passed. Bandit completed. pip-audit reported no known Python-package vulnerabilities. | Skipped tests are not passes. pip-audit does not scan OS packages. Bandit has one narrowly scoped B105 suppression for the OAuth2 `"token_type": "Bearer"` protocol field; the actual access token is random and persisted only as a SHA-256 hash. |
| PostgreSQL 16 | Separate migration/runtime identities, Alembic migration execution, RLS/privilege checks, custom-format pg_dump/pg_restore and tenant-isolation checks against the restored database passed. | Does not validate a managed production database, key custody, off-host retention or production failover. |
| PostgreSQL PITR | Physical `pg_basebackup`, WAL archiving and point-in-time recovery passed. The pre-target marker was restored once; the post-target marker was excluded; the recovered cluster left recovery mode. | One-runner Docker test only. It does not establish a production RTO/RPO or prove off-host/immutable backup, archive-gap alerting or restore after host/volume loss. |
| Redis Streams | Redis publisher/consumer integration, pending/reclaim/ACK behavior, durable idempotency and publisher/consumer process-crash windows passed. | Delivery is at-least-once. External effects require receiver-side durable idempotency. |
| Redis Sentinel failover | Three Sentinel peers, 2-of-3 quorum, promotion, application-client recovery and former-primary rejoin/replication passed. | Single Docker host/network; not independent AZ/region quorum or a production SLA. |
| Redis TLS/ACL | TLS-only Redis/Sentinel endpoints, hostname verification, distinct ACL identities and unauthenticated-client rejection passed. | Server authentication plus ACLs; mutual-TLS client identity is not demonstrated. |
| Redis network partition | Live former primary isolated from replica/Sentinel peers; `min-replicas-to-write` rejected stale writes with `NOREPLICAS`; Sentinel promoted the replica; cached client recovered; former primary rejoined and replicated after healing. | Single-host firewall fault injection; does not model every asymmetric, multi-host or cross-zone partition. |
| Redis AOF | Forced process termination and restart against the same persistent volume recovered stream/group/pending state. | Same volume and host; not volume loss, disk loss or off-site recovery. |
| Container security | Pinned base-image digest guard, production image build, non-root runtime smoke test, CycloneDX SBOM and strict Trivy HIGH/CRITICAL gate passed. A Sigstore build-provenance attestation for the SBOM file was signed and uploaded to Rekor and the repository. | Point-in-time scan of one image. The attestation subject is the SBOM file, not the OCI image, and does not prove SBOM completeness or a clean state beyond that scan. |
| CodeQL SAST | [CodeQL run #6](https://github.com/delulu-Subh/FraudLens/actions/runs/53305833682) completed Python, JavaScript and GitHub Actions security-extended analysis. All three SARIF uploads were processed successfully. | Successful query execution/upload is not a zero-alert statement. The CodeQL alert queue and each SARIF report require reviewer triage. |
| Model evaluation leakage control | Optional `--entity-disjoint` mode assigns each entity to one chronological partition and purges entities whose observed rows cross partition boundaries. Direct split and manifest tests pass. | One-dataset observed-entity leakage control; it is not time-block uncertainty estimation, an independent external holdout, or evidence of long-term issuer generalization. |

## Retained container and SBOM provenance artifacts

From [CI run #982](https://github.com/delulu-Subh/FraudLens/actions/runs/53305833678):

- `fraudlens-container-security`: artifact ID `18469765410`, 201,376 bytes, ZIP SHA-256 `sha256:3f7f242f7d10c942cda63aa0686109f3b1fc9604f4e36cb68320dfe118b85800`.
- `fraudlens-sbom-provenance`: artifact ID `18469352592`, 6,485 bytes, ZIP SHA-256 `sha256:27b35d3832b5392c1d1c3ecc58d03a7c9e1cee7a274f5d43ecd8833a262cf9ee`.
- Both expire **2027-04-02 13:46:02 UTC**.

The built Docker image ID is `sha256:e7782231e2a21170bac485571035ae67bd58324e9a4e6ef8d44592e970b8100e`. The SBOM attestation subject is `fraudlens-sbom.cdx.json@sha256:79224c0be3b0f81b5f06a4fe6386fd66d40f915b15b6e2849dd748a09f326964`. GitHub published the attestation at [repository attestation 90116489](https://github.com/delulu-Subh/FraudLens/attestations/90116489); the transparency-log entry is [Sigstore Rekor index 4701680619](https://search.sigstore.dev?logIndex=4701680619).

After downloading the report and provenance artifacts, verify the SBOM file attestation with:

```bash
gh attestation verify fraudlens-sbom.cdx.json -R delulu-Subh/FraudLens
```

This attestation records build provenance for the SBOM file. It is not an OCI image signature or provenance statement for the container image. The artifact ZIP digests above are not the container image ID. Preserve the actual image identity alongside the downloaded SBOM and Trivy report for any release candidate.

## Retained CodeQL SARIF reports

From [CodeQL run #6](https://github.com/delulu-Subh/FraudLens/actions/runs/53305833682), each report is retained until **2027-04-02 13:46:02 UTC**:

| Language | Artifact ID | Size | Artifact ZIP SHA-256 |
|---|---:|---:|---|
| JavaScript | 18469535005 | 83,165 bytes | `sha256:3bc3639617fd5bd7653c7e6eb440e9cd4df718a0d8b17a1b87e7ce505e05e8ef` |
| Python | 18468796664 | 47,163 bytes | `sha256:ff221e1cab1a6464ff43bc1e008cdef71b69e3a25805bcd13445a94208c9cfdd` |
| GitHub Actions | 18467854041 | 19,383 bytes | `sha256:b626c89d5c0ddffaf0de87882575cbcb8f4994427db3f6f5dd90daa9d1a0230a` |

Download and archive the SARIF files before expiry. Inspect the CodeQL alert queue, assign owners and record whether each finding is fixed, not applicable or accepted as a time-bounded risk. Do not infer a clean scan from successful report upload.

## Model evaluation protocol

Default training retains its existing chronological split when the `Time` field is available. For a stable entity key, the optional mode is:

```bash
fraudlens train --data data/raw/transactions.csv --target-column is_fraud --entity-column account_id --entity-disjoint --bootstrap-replicates 1000
```

The entity-disjoint mode:
- derives chronological cutoffs for train/calibration/validation/test;
- places an entity in one partition only if all its observed rows fall inside that period;
- purges every entity that spans a partition boundary;
- records source, retained and purged row/entity counts, cutoffs and per-partition totals in the training manifest; and
- refuses to fall back to a random split if the requested time column or class support is unavailable.

The purge can materially change partition proportions. Inspect the recorded counts and class support before interpreting metrics. The option does not provide time-block bootstrap confidence intervals, a second independent issuer/time period, label-maturation correction, or independence between different entities over time.

## Repository control map

| Review topic | Primary evidence |
|---|---|
| Tenant isolation, RLS and role separation | `src/fraudlens/storage.py`, `migrations/`, `tests/test_postgres_tenant_rls.py`, PostgreSQL jobs in CI #982 |
| Producer/investigator identity | `src/fraudlens/security.py`, `src/fraudlens/web/`, OIDC and OAuth2 tests |
| Trusted source provenance | `src/fraudlens/feature_provider.py`, `docs/contracts/issuer-feature-provider.openapi.yaml`, `docs/ISSUER_SANDBOX_INTEGRATION.md` |
| Signed model registry/governance | Model registry/governance modules, migrations, governance tests and model governance docs |
| Outbox, consumer receipts and DLQs | `src/fraudlens/outbox.py`, `src/fraudlens/stream_consumer.py`, Redis integration tests and `docs/REALTIME_RUNBOOK.md` |
| Monitoring and notification history | `src/fraudlens/model_monitoring.py`, `src/fraudlens/monitoring_notifications.py`, `src/fraudlens/monitoring_receiver.py` |
| Threat model and residual risks | `docs/THREAT_MODEL.md`, `SECURITY.md` |
| Build, SAST and dependency automation | `Dockerfile`, `.github/workflows/ci.yml`, `.github/workflows/codeql.yml`, `.github/dependabot.yml`, `docs/CONTAINER_SECURITY.md` |

All GitHub Actions dependencies in CI and CodeQL are pinned to immutable commit SHAs. Dependabot version-update schedules are configured weekly for pip and GitHub Actions. This does not itself enable repository-level Dependabot security alerts, secret scanning, push protection or dependency graph.

## Owner-side repository settings to verify

Before accepting the review candidate, a repository administrator should verify in GitHub settings:

1. Protect `main`: require pull requests and at least one independent approval; dismiss stale approvals; require conversation resolution; restrict force-push and branch deletion.
2. Require the Python test matrix, PostgreSQL/Redis integration jobs, container-security job and CodeQL checks as status checks before merge.
3. Enable the dependency graph, Dependabot alerts and security updates, secret scanning and push protection where supported by the repository plan.
4. Confirm CODEOWNERS or an equivalent review ownership policy for security-sensitive paths.
5. Review the CodeQL alerts and any Dependabot alerts; record remediation or approved exceptions.

No repository rulesets were returned by the repository Rulesets API when this evidence was collected. Classic branch-protection settings were not visible through the available review connection and must be verified directly by the repository owner. Do not assume branch protections exist.

## External validation required before production use

These items cannot be truthfully closed by repository-only CI:

1. **Issuer/processor integration:** obtain real sandbox access, credentials, client certificates, CA chain and signing keys; validate provider identity, field semantics, schema parity, key rotation/revocation, freshness and replay behavior using provider-issued synthetic test records.
2. **Identity provider:** configure a real OIDC tenant and validate redirect URI restrictions, MFA/conditional access, signing-key rollover, session/logout policy, account lifecycle and deprovisioning.
3. **Downstream business handling:** install a domain-specific handler and receiver; verify HMAC, stable event-ID idempotency and durable deduplication before every external side effect. Exercise retries and duplicate delivery in the receiver's actual environment.
4. **Secrets and key custody:** validate production secret-manager integration, rotation, revocation, access review, recovery and separation of duties for database, Redis, OIDC, issuer and model-signing keys.
5. **Production database recovery:** provision encrypted off-host/immutable base backups and continuous WAL archives, monitor gaps, protect archive credentials, and run scheduled restore drills on the real storage topology. Set and demonstrate approved RPO/RTO.
6. **Production broker resilience:** place Sentinel quorum across independent failure domains, validate network policy and split-brain behavior on the deployed topology, define persistence/retention and DLQ operations, and measure detection/promotion/client-recovery times.
7. **Operations:** deploy the monitoring schedule and notification receiver, route alerts to an owned on-call process, test escalation and incident acknowledgement, and set queue/backlog/latency capacity limits.
8. **Data and model risk:** validate representative issuer data, longer-period temporal holdouts, time-block uncertainty estimates, calibration under prevalence shift, label quality/delay, fairness/privacy obligations and human-review effectiveness. Review the retained entity-disjoint holdout methodology and purge ratios for each candidate dataset.
9. **Independent assurance:** complete source review, penetration testing, threat-model challenge, dependency/container review, privacy and applicable regulatory assessment. Record findings, severity, owners, remediation, retest evidence and accepted residual risks.

## Reviewer questions

- Are tenant identity and all tenant-scoped reads/writes enforced at the database boundary as well as the application layer?
- Can runtime identities alter schema, disable RLS, read another tenant's data or modify audit/governance history?
- Are credential, model-signing and issuer keys protected and rotated independently of the application?
- Does the event pipeline preserve intended at-least-once semantics through crashes, retries, DLQ replay and downstream receiver behavior?
- Does the deployed Redis and PostgreSQL topology match the failure assumptions tested in CI?
- Are model metrics and decision thresholds justified by actual fraud prevalence, investigator capacity and the cost function?
- Are audit records exported to storage that administrators of the application/database cannot silently rewrite?
- Are CodeQL and Bandit findings dispositioned and dependency updates reviewed before merge?
- Which residual risks are accepted, by whom, for what period and with what compensating controls?

## Safe-use boundary

Do not use live PAN, CVV/CVC, PIN, magnetic-stripe data or payment-authentication secrets. Do not connect this candidate to live payment authorization or automate declines. Keep the application in a synthetic/anonymized test environment until external gates above are completed and formally approved.
