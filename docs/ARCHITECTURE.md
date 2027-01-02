# Architecture and design plan

## Product objective

A transaction enters the scoring path, receives one or more model scores, is assigned a priority band, and can be converted into a review case. An investigator records the decision and supporting notes. Model evaluation and monitoring remain separate from case outcomes.

## Component flow

```mermaid
flowchart TD
    A[CSV / benchmark dataset] --> B[Schema validation]
    B --> C[Chronological train / validation / test split]
    C --> D[Supervised models]
    C --> E[Unsupervised anomaly models]
    D --> F[Validation threshold and cost selection]
    E --> F
    F --> G[Held-out test evaluation]
    G --> H[Versioned model bundle]
    H --> I[Batch scoring]
    H --> O[Single-event REST scoring API]
    O --> P[SQLite transaction event log]
    P --> Q[Server-Sent Events dashboard]
    P --> J[Risk-tier routing]
    I --> J
    J --> K[Investigator review]
    K --> L[Case outcome and audit event]
    M[Reference / current feature batches] --> N[PSI drift report]
    R[Synthetic event simulator] --> O
```

## Design principles

1. **No accuracy-led model selection.** Report average precision / PR-AUC, precision, recall, F1, ROC-AUC, confusion counts, alert rate, and estimated cost. Fraud rate is the PR-AUC reference level.
2. **Thresholds are operating policies.** Select them on validation data using explicit cost assumptions and optional review capacity. Never select the threshold from test performance.
3. **Temporal generalization matters.** Keep complete timestamp groups together. Use expanding-window walk-forward folds with separate training, validation and future test periods; tune each fold threshold on validation only. The two-day benchmark cannot establish long-term temporal stability. Stratified row-bootstrap intervals are conditional diagnostics and do not model time/entity dependence.
4. **Unsupervised models are triage signals.** Isolation Forest and the MLP autoencoder are fit on legitimate training rows. Their anomaly scores are not fraud probabilities and need separate threshold validation.
5. **Human decision is separate from model score.** An alert is not a confirmed fraud case. Only an investigator can record a final outcome in this prototype.
6. **Explainability must match feature semantics.** SHAP describes contributions in the model's feature space. PCA components do not provide directly interpretable transaction reasons.
7. **Monitor the whole operating system.** Feature drift, score drift, delayed labels, model performance, alert volume, investigator capacity, false-positive burden, and fraud loss are related but distinct signals.

## Data contracts

### Training input
- CSV with a binary target (`Class`, `fraud`, `is_fraud`, `target`, or `label`; configurable).
- Numeric predictor columns only in the initial baseline.
- Identifier columns named `id`, `transaction_id`, `transactionid`, or `Unnamed: 0`, and alternate target aliases, are excluded from model features.
- User-provided `--exclude-columns` must remove post-decision fields such as chargeback outcomes, analyst dispositions, and investigation results.
- Missing / infinite feature values and missing labels fail fast. No silent row dropping or implicit imputation.
- Both classes must occur in every split.

### Scoring input
- CSV containing every feature listed in the saved model bundle.
- Same data definitions, units, preprocessing, and feature-generation logic as training.
- The target is not required.
- Output adds model name, raw score, validation reference percentile, risk tier, selected threshold, and rank.

### Case record
- Transaction reference, model score, percentile, tier, model name, status, amount if present, analyst, notes, original row payload, timestamps.
- Audit event for initial case creation and each review update.

## Model matrix

| Model | Learning setup | Why it is included | Main caveat |
|---|---|---|---|
| Logistic Regression | Supervised, class-weighted | Transparent baseline; linear decision boundary | May underfit nonlinear fraud patterns; class weighting changes score calibration |
| Random Forest | Supervised, balanced subsampling | Nonlinear interactions and robust benchmark | Can overfit sparse fraud patterns; large memory use |
| XGBoost | Supervised, positive-class weighting | Strong tabular boosting baseline | Optional package; tuning and leakage control required |
| Isolation Forest | Unsupervised, legitimate-only fit | Flags unusual feature combinations | Novelty is not equivalent to fraud |
| MLP autoencoder | Reconstruction model, legitimate-only fit | Learns a normal-transaction representation | Reconstruction error can miss fraud that resembles normal traffic |

## Persistence

SQLAlchemy persists `transaction_events`, `cases`, append-only case audit events, tenants, producer credentials and a transactional outbox. SQLite is retained for local development and tests. Production requires PostgreSQL, Alembic migrations and separate migration/runtime roles; PostgreSQL row-level security is forced on tenant-owned protected tables. A scored event, optional case/audit record and outbox row commit together. A separate publisher delivers at-least-once to Redis Streams; a consumer group uses database receipts and ACK-after-commit, with retry and dead-letter paths. Redis streams are not automatically trimmed. Local development uses SSE; production disables persistent SSE in web workers and uses bounded tenant-scoped polling. Never store card numbers, CVV, PIN, track data, or unnecessary personal information in the case payload.

## Security boundary

Implemented application controls include scrypt-hashed local investigator passwords, optional OIDC authorization-code sign-in for pre-linked immutable issuer/subject identities, role-based route authorization, CSRF protection for browser state changes, secure session cookies, request/upload limits, rate limiting and security headers. Producer credentials are individually issued, stored as hashes and revocable; production producers exchange them for short-lived scoped OAuth2 access tokens. Tenant identity comes from the authenticated producer or investigator, not caller-supplied tenant fields. PostgreSQL forced RLS provides a second tenant boundary.

Production ingestion rejects client-supplied feature vectors and uses a configured trusted feature-provider adapter. The bundled generic issuer adapter requires mTLS, a trusted Ed25519 response signature, identity/schema/event-time binding, freshness checks and exact model-feature validation. Production model bundles are signature-verified before deserialization. Production CSV batch scoring is disabled because a signed/trusted batch-source contract is not yet implemented.

These controls are integration primitives, not evidence of a live issuer connection or production certification. Still outstanding are a real issuer/processor sandbox and field-semantic validation, deployment-specific OIDC and secret provisioning, a concrete downstream domain handler, event-ID idempotency for external side effects, external immutable audit replication, tested backup retention/PITR/failover and RTO/RPO, sustained load/latency evidence, and an independent penetration test. FraudLens does not approve, decline, hold or block payments and must not be connected to live cardholder data.
