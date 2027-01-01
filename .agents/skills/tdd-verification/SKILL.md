---
name: tdd-verification
description: Use for every FraudLens model, scoring, ingestion, event, case, security or AI-assistant change. Enforce vertical-slice TDD and evidence-based verification.
---

# TDD and verification
- Test public seams: CLI, scoring service, authenticated API, producer API, case service, event consumer, model registry service or persisted evaluation output.
- Write one behavior-focused failing test, run it, implement the smallest change, rerun focused and adjacent regression tests, then refactor after green.
- Preserve time-aware splits, calibration/threshold/final-test separation and label-maturation rules.
- Keep raw anomaly scores distinct from calibrated fraud probabilities.
- Enforce tenant/producer/investigator scope for records, feeds and exports.
- Ensure duplicate event delivery cannot create duplicate business side effects.
- Preserve signed artifact verification and append-only audit/governance history.
- Provider failure or malformed agent output must not block or alter the champion scoring path.
- Agent text cannot mutate case labels or model lifecycle state.
- Rerun current CI on the current head. Report exact Python matrix, Ruff, Bandit, pip-audit and PostgreSQL results; do not copy old statuses or imply unrun checks passed.
