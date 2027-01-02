# Model evaluation protocol

## Problem framing

Fraud detection is a rare-event decision problem with a finite investigator capacity. The useful question is not “How accurate is the classifier?” It is “At an agreed review capacity and cost profile, how many frauds are captured, how many legitimate transactions are interrupted, and what workload does the system create?”

## Data partitioning

The pipeline uses four disjoint chronological partitions when `Time` is present:

- 50% earliest rows: estimator training.
- Next 10%: probability calibration.
- Next 20%: validation and operating-threshold selection.
- Latest 20%: final test evaluation.

Each timestamp group remains wholly inside one partition. The estimator is fitted only on training rows. A per-model Platt-style sigmoid calibrator is fitted on the independent calibration partition without class reweighting. The validation partition selects the operating threshold using calibrated probabilities. The final test period is not used to fit the estimator, calibrator or threshold.

For datasets without a time field, a stratified four-way random split is used and clearly labelled as a fallback. This is a research fallback, not a substitute for production time/entity holdouts. A production evaluation should use entity-aware and time-aware backtesting, preserve label-maturation windows, and prevent the same card/account/customer from leaking across partitions where applicable.

### Optional entity-disjoint chronological holdout

For datasets with both a stable entity identifier and a chronological field, use `--entity-column` together with `--entity-disjoint`:

```bash
fraudlens train --data data/raw/transactions.csv --target-column is_fraud --entity-column account_id --entity-disjoint --bootstrap-replicates 1000
```

This mode requires the configured time column (default `Time`) and does not fall back to random splitting. It first establishes the chronological train/calibration/validation/test cutoffs, then assigns an entity to a partition only when all of its observed rows fall inside that one period. Any entity with observations spanning a boundary is purged from every partition. The training manifest records source, retained and purged row/entity counts, time cutoffs and per-partition row/entity totals; raw entity values are not written to the manifest.

Purging can materially change effective partition proportions and can make a dataset unusable when entities span long periods. The pipeline rejects a partition that lacks either class instead of weakening the split or silently reverting to a random split. Inspect the recorded purge counts before interpreting metrics. This is a stronger leakage control for observed entities, but it does not provide a second independent issuer/time period, correct label-maturation bias, or account for temporal dependence between different entities. Combine it with longer-period external validation and time-aware uncertainty estimates.

## Primary and secondary measures

- **Average precision (AP / PR-AUC):** primary ranking metric under severe imbalance. State the convention used; this project uses `sklearn.metrics.average_precision_score`.
- **Precision:** fraction of alerts that are fraud among reviewed alerts.
- **Recall:** fraction of all labelled fraud captured by the alert threshold.
- **F1:** a single operating-point harmonic mean, secondary to the cost/capacity view.
- **ROC-AUC:** secondary ranking measure; it can look optimistic under extreme imbalance.
- **Alert volume / alert rate:** review workload.
- **Precision@K / Recall@K:** capture quality at fixed alert budgets (0.1%, 0.25%, 0.5%, 1%, and 2% of scored transactions).
- **TP / FP / TN / FN:** expose the operational error types.
- **Estimated cost:** `FP × false_positive_cost + FN × false_negative_cost`.

## Uncertainty estimation and entity-aware resampling

The default final-test uncertainty calculation uses a stratified row percentile bootstrap. It resamples negative and positive test rows separately, so the bootstrap conditions on the observed test class counts. This is a row-level sampling assumption; it does not account for repeated transactions from the same card, account or customer.

When the dataset has a stable entity identifier, training can use `--entity-column <column>` to calculate entity-cluster percentile intervals:

```bash
fraudlens train --data data/raw/transactions.csv --target-column is_fraud --entity-column account_id --bootstrap-replicates 1000
```

The entity identifier is validated and carried only as split metadata. It is removed from every estimator/calibrator feature matrix and is not included in the model feature contract. The final-test bootstrap samples whole entities with replacement within three observed cluster-composition strata: negative-only, positive-only and mixed-label entities. The number of clusters in each stratum is held constant across replicates. Report metadata records the resampling unit, the cluster counts in each stratum, the number of test entities, and that the interval is conditional on the observed cluster-composition strata. At least ten distinct entities are required.

This option accounts for within-entity dependence in the held-out test sample. It does **not** make the training, calibration, validation and test partitions entity-disjoint; the same entity can still occur in more than one partition. It also does not account for temporal dependence between entities or solve time-varying entity behaviour. Do not describe these intervals as fully cluster-independent or time-independent confidence bounds. A stronger production/model-risk protocol still needs entity-disjoint and time-block holdouts, longer observation periods, label-maturation controls and independent validation.

When no entity column is supplied, the existing stratified row bootstrap remains unchanged. The training manifest records the chosen method, seed, replicate count, entity column (if provided), test entity count and limitations. Entity values themselves are not copied into the manifest or bootstrap output.

## Threshold optimization

The threshold is selected over validation scores by minimizing the configured operating cost. A review-capacity constraint can disallow thresholds that produce too many alerts. The selected threshold is frozen before the test set is evaluated.

The supplied costs are assumptions, not empirically estimated loss. Run a sensitivity grid. For example, vary false-negative / false-positive cost ratios across 10:1, 50:1, 100:1, and 500:1, and vary review capacity. Report whether model ranking and threshold behaviour change.

### Walk-forward cost-ratio sensitivity

The walk-forward command evaluates a default grid of false-negative / false-positive cost ratios: 10:1, 50:1, 100:1 and 500:1. Supply a different unique positive grid with `--cost-sensitivity-ratios 5,25,100`.

For sensitivity comparisons, false-positive cost is normalized to 1.0 and false-negative cost is set to the selected ratio. This preserves the relative error penalty while avoiding a misleading dependency on arbitrary currency units. Each candidate and fold receives a separately optimized threshold from its calibrated validation scores. The model itself is not refitted for each scenario.

For every ratio, compare validation-selected threshold, estimated validation cost, alert rate, precision/recall and fold-local model rank. The cross-scenario stability summary indicates how model ordering changes as the assumed relative cost changes. Inspect the separate `walk_forward_backtest_cost_sensitivity.csv` output with the JSON scenario detail.

After the threshold is frozen from validation labels, compute held-out test metrics for that scenario. These test metrics are reporting-only. Never use test cost, precision, recall or AP to choose the ratio, rank a model, or change the threshold. The ratios are scenario assumptions, not empirically verified bank economics; review capacity and cost inputs still require institution-specific validation.

### Walk-forward uncertainty diagnostics

The chronological backtest reports moving-block bootstrap intervals within each held-out fold. The default moving-block length is the ceiling of the cube root of the number of distinct test timestamps; `--time-block-size` overrides this in timestamp groups. Resampling preserves all rows with a common timestamp and draws contiguous timestamp-group blocks with replacement. It allows fraud prevalence to vary, and discards replicates with fewer than five examples of either class. It requires at least ten distinct timestamp groups and at least 80% valid replicates before reporting percentile intervals.

These intervals are conditional on a fixed fitted estimator and the threshold selected on that fold's validation data. They describe uncertainty within the observed fold test window under a local time-dependence assumption. They do not capture refitting, calibration, threshold-selection, training-history or between-fold uncertainty. Cost is reported per 1,000 sampled rows because timestamp groups may contain different numbers of events.

When an entity identifier is supplied to the backtest with `--entity-column`, a separate whole-entity cluster bootstrap is also reported. It samples entire entities within the negative-only, positive-only and mixed-label cluster-composition strata, holding the number of entities per stratum fixed. This conditions on the observed cluster-composition counts and requires at least ten distinct test entities. The entity ID is excluded from model features.

Do not interpret the separate time-block and entity-cluster intervals as a joint correction. The former does not account for recurring-entity dependence; the latter does not preserve chronological block dependence. The entity bootstrap also does not make training and test periods entity-disjoint; a recurring account can appear in both. IDs are used only as resampling metadata, excluded from model features and omitted from report values. A joint two-way time/entity resampling procedure is not implemented. When a method lacks sufficient groups, class support or entities, the report marks the interval unavailable rather than silently substituting a row bootstrap. A disabled bootstrap (`--bootstrap-replicates 0`) produces no intervals.

## Required experiment table for the final portfolio

| Experiment | Split / policy | Models | Primary outputs |
|---|---|---|---|
| Baseline | Chronological | Logistic Regression | AP, precision, recall, alert rate, cost |
| Tree models | Same split | Random Forest, XGBoost | AP lift vs baseline, workload, error counts |
| Anomaly detection | Legitimate-only fit | Isolation Forest, MLP autoencoder | AP, capture at fixed alert rate, false-alert load |
| Cost sensitivity | Same validation/test periods | Champion candidates | Threshold and cost under each ratio |
| Capacity constraint | Fixed alert budgets | All score models | Recall at top 0.1%, 0.25%, 0.5%, 1% |
| Drift stress | Shifted features | Champion | PSI, score distribution, alerts, later labelled performance |


## Matured-label cohort monitoring

The monitoring path evaluates the active champion on non-overlapping, complete UTC cohorts rather than treating one rolling 90-day aggregate as a trend. The default report uses eight seven-day cohorts, excludes the configured maturation interval (24 hours by default), and compares the newest complete cohort with the immediately preceding three cohorts. Event inclusion uses the persisted transaction-event creation timestamp; this is an operational cohort clock, not a claim that issuer event-time semantics have been validated.

For each cohort, the report uses only the latest append-only adjudication revision and reports event count, label coverage, score coverage, class counts, AP, ROC-AUC, operating-point metrics, and calibrated Brier/log-loss where score semantics permit. A cohort is eligible for a metric comparison only when it has at least 100 scored labelled events, at least 10 positives, at least 10 negatives, and a defined AP. A truncated sample (20,000 events) suppresses all drift comparisons rather than issuing alerts from a biased partial sample. Insufficient baseline or current-cohort evidence is reported explicitly; missing evidence is not interpreted as stable performance.

Input-population monitoring is evaluated separately from labelled model performance. It compares numeric feature payloads from all events in the latest cohort against the pooled events in the immediately preceding baseline cohorts, so it does not wait for label adjudication. The default minimum is 100 baseline and 100 latest-cohort events. The report includes per-feature PSI, valid counts, missing rates, source schema versions, and event-payload hashes; raw feature values are not copied into the monitoring report. PSI below 0.10 is stable, 0.10–0.25 is a watch, and at least 0.25 is drift. A missing-rate increase of at least 5 percentage points is also treated as drift. If payload keys or source schema versions differ, contain prohibited fields, or cannot be compared as numeric features, PSI is suppressed and a schema/payload issue is raised instead of silently comparing incompatible inputs.

The report exposes two independent domains: `input_feature_drift` and `labelled_model_performance`. Feature PSI is a population-shift statistic, not proof that fraud-detection performance has degraded. AP/Brier degradation alerts still require sufficient matured labels and the existing cohort evidence gates. A feature-drift alert can therefore coexist with stable AP/Brier, and the inverse is also possible.

The initial advisory signals are:

- AVERAGE_PRECISION_DEGRADATION: latest-cohort AP is at least 0.05 below the median AP of the preceding three eligible cohorts.
- BRIER_SCORE_DEGRADATION: calibrated latest-cohort Brier score is at least 0.02 worse than the median calibrated baseline. This alert is suppressed unless all baseline cohorts and the current cohort have calibrated probabilities.
- LABEL_PREVALENCE_SHIFT: current matured-label prevalence is below half or above twice the median baseline prevalence.
- LABEL_COVERAGE_LOW: fewer than 80% of events in a sufficiently large latest cohort have an adjudicated label.
- SCORED_LABEL_COVERAGE_LOW: fewer than 99% of adjudicated events have a valid finite champion score.
- FEATURE_DISTRIBUTION_DRIFT / FEATURE_DISTRIBUTION_WATCH: one or more numeric input-feature PSI values cross the 0.25 drift or 0.10 watch thresholds, respectively.
- FEATURE_SCHEMA_OR_PAYLOAD_ISSUE: feature payload keys or numeric comparability changed; PSI comparison is suppressed until the contract is reviewed.

These thresholds are starting operational heuristics, not statistically validated control limits, confidence bounds, or production approval criteria. Alerts require investigator/model-risk review of data quality, label policy, cohort mix, and feature/provider changes. They do not modify thresholds, labels, cases, model assignments, or deployments. They do not replace the stricter 500-paired-label, 25-per-class, 95%-coverage promotion evidence gate.

Authenticated platform model-governance operators can inspect the tenant-scoped report at GET /api/models/monitoring/delayed-label-drift. A trusted scheduled job can run fraudlens monitor-label-drift --tenant-id <id> --output reports/matured_label_drift.json. Recurring scheduling and external alert delivery are deployment responsibilities; the CLI does not send notifications or automatically promote a model.

## Reporting rules

1. Report fraud prevalence in each partition.
2. Compare model performance at a fixed threshold policy and at a fixed alert budget. Use the `fraudlens plot` command for held-out PR curves and the champion confusion matrix.
3. Include PR curve and confusion matrix for the chosen operating point.
4. Never imply synthetic demo performance is benchmark performance.
5. Never state raw anomaly outputs are calibrated probabilities.
6. Record random seeds, feature list, library versions, data hash, and split boundaries for reproducibility.
7. Do not promote the best test score after trying many configurations; use validation for model choice and reserve test data for a final estimate.


## Probability calibration

Every supervised and anomaly baseline receives a per-model sigmoid score calibrator. The calibrator learns a one-dimensional mapping from the model's raw score to an estimated fraud probability using only the dedicated calibration partition. Calibration preserves the observed calibration prevalence; it does not use class weights or rebalance the calibration sample. The estimator is not refitted using calibration rows.

Report Brier score and log loss as proper scoring rules, plus expected and maximum absolute calibration error across equal-width probability bins. Reliability-bin counts, mean predicted probability and observed fraud rate are retained in the training report. Evaluate calibration quality on the final test partition only after calibration and threshold selection are frozen. Reassess it when prevalence, feature distributions or label-maturation patterns change. A probability estimate is not a guarantee of fraud and must not be treated as authorization to decline a transaction.
