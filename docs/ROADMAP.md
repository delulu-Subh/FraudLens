# Delivery roadmap

## Milestone 1 — Reproducible baseline (implemented in this starter)

- [x] Modular package and CLI.
- [x] Public benchmark download instructions and synthetic smoke-test generator.
- [x] Dataset schema checks and chronological split.
- [x] Logistic Regression, Random Forest, optional XGBoost, Isolation Forest, MLP reconstruction model.
- [x] Validation-only cost threshold selection and test metrics.
- [x] Batch risk scoring and empirical percentile ranking.
- [x] PSI data-drift checks and optional SHAP hooks.
- [x] Flask investigation queue, outcomes, notes, and audit events.
- [x] Unit tests and evaluation documentation.

## Milestone 2 — Make the evaluation credible

- [ ] Add rolling / expanding-window backtests across multiple chronological windows.
- [ ] Add top-k precision, recall, fraud capture, and cost at fixed alert budgets.
- [ ] Add calibrated probability support (e.g., calibration curves and calibration fitted on a dedicated calibration partition).
- [ ] Add bootstrap confidence intervals for AP, precision, recall, and cost.
- [ ] Add reproducibility manifest: source hash, row counts, feature contract, split boundaries, package versions, model parameters, and training run ID.
- [ ] Add feature ablations and leakage probes.
- [ ] Add score / alert distribution monitoring and delayed-label performance reporting.

## Milestone 3 — Investigator workflow

- [x] Add local user accounts, password hashing, investigator role checks, login throttling, CSRF protection, and session security defaults.
- [ ] Integrate OIDC/SSO for workforce identity and per-producer service credentials/mTLS.
- [ ] Add case assignment, SLA age, bulk actions, evidence attachments, and structured disposition reasons.
- [ ] Add review-capacity queue policies, alert deduplication, and entity-level case aggregation.
- [ ] Add feedback exports with label provenance and reviewer disagreement analysis.
- [ ] Add data retention controls, PII minimization, and audit export.

## Milestone 4 — Local real-time simulation (implemented)

- [x] Add single-event REST scoring with strict model-feature validation.
- [x] Persist every incoming event and open cases for MEDIUM/HIGH risk.
- [x] Add Server-Sent Events and live dashboard counters/feed.
- [x] Add a synthetic event simulator with optional injected anomalies.
- [x] Add health, summary, recent-event API endpoints and integration-ready API contracts.

## Milestone 5 — Production engineering (partially implemented; NOT production approved)

- [x] Add service bearer authentication for transaction ingestion and minimize its external response.
- [x] Add a local user/role baseline, CSRF protection, login throttling and security headers.
- [x] Fail closed on production secrets, require shared rate-limit storage and a signed model artifact.
- [x] Run Docker with Gunicorn as a non-root user; add health checks.
- [x] Add CSV row/column bounds, generic error responses, and tamper-evident audit hash chaining.
- [x] Add CI tests, Ruff, Bandit and dependency vulnerability auditing.
- [ ] Integrate OIDC/SSO, per-producer identity/rotation, scoped credentials and mTLS.
- [ ] Build trusted issuer-side feature generation, lineage and training-serving parity.
- [ ] Move to Postgres with Alembic migrations, least-privilege database roles, backups and restore tests.
- [ ] Replace database polling with a durable broker and worker/consumer groups.
- [ ] Add retries, dead-letter handling, durable idempotency keys, backpressure and timeout policies.
- [ ] Add production model registry, approval gates, rollback, and champion/challenger deployment.
- [ ] Add service latency, queue depth, model metrics, data-quality monitoring and alerting.
- [ ] Add external immutable audit replication, privacy/retention controls, and independent security testing.

## Portfolio acceptance criteria

A hiring reviewer should be able to clone the repository, install it, generate smoke-test data, run unit tests, train the baselines, inspect the threshold/cost report, score a holdout file, and launch the investigator UI locally. Final portfolio evidence should include benchmark results, PR curves, cost/capacity sensitivity, a drift scenario, model limitations, and a short recorded walkthrough.
