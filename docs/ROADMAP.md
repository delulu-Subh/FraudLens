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

- [x] Add expanding-window walk-forward backtests with timestamp-group boundaries, per-fold validation thresholds, and fold stability summaries.
- [x] Add top-k precision, recall, and fraud capture at fixed percentage and absolute alert budgets (cost at selected operating thresholds remains in the main metrics).
- [ ] Add calibrated probability support (e.g., calibration curves and calibration fitted on a dedicated calibration partition).
- [x] Add stratified row-bootstrap confidence intervals for AP, operating precision/recall, cost, and top-1% capture (temporal/entity block bootstrap remains future work).
- [x] Add reproducibility manifest: source/canonical hashes, row counts, class counts, feature contract, split boundaries, package versions, model parameters, seeds, and training run ID.
- [ ] Add feature ablations and leakage probes.
- [ ] Add score / alert distribution monitoring and delayed-label performance reporting.

## Milestone 3 — Investigator workflow

- [ ] Add authenticated users, roles, permissions, and CSRF protection.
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

## Milestone 5 — Production engineering (not implemented)

- [ ] Move from SQLite to Postgres and add Alembic migrations.
- [ ] Replace database polling with Redis Streams or Kafka and worker/consumer groups.
- [ ] Add retries, dead-letter handling, idempotency keys, backpressure, and model timeout policies.
- [ ] Add authenticated API clients, user identities, roles, CSRF protection, and rate limits.
- [ ] Add model registry, approval gates, rollback, and shadow / champion-challenger deployment.
- [ ] Add service health, latency, queue depth, model metrics, and data-quality observability.
- [ ] Add security review, threat model, dependency scanning, secrets management, encryption, and deployment runbook.

## Portfolio acceptance criteria

A hiring reviewer should be able to clone the repository, install it, generate smoke-test data, run unit tests, train the baselines, inspect the threshold/cost report, score a holdout file, and launch the investigator UI locally. Final portfolio evidence should include benchmark results, PR curves, cost/capacity sensitivity, a drift scenario, model limitations, and a short recorded walkthrough.
