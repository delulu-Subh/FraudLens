# Walk-forward model comparison

## Purpose

The walk-forward command evaluates whether supervised candidates remain useful across later chronological periods. It is not a substitute for a long external holdout, an issuer-specific pilot, or a formal model-risk review.

Run it with:

    fraudlens backtest --data data/raw/creditcard.csv --target-column Class --folds 3 --min-train-fraction 0.50 --models logistic_regression,random_forest,extra_trees,hist_gradient_boosting --random-seed 42

The command requires a chronological column. It does not fall back to random splitting. Equal timestamps remain together. Every fold uses four ordered windows:

1. Historical training rows fit the estimator.
2. Later calibration rows fit that candidate's sigmoid probability calibrator.
3. The following validation rows select the operating threshold and rank candidates.
4. Still-later test rows provide held-out evaluation metrics.

The rolling-origin training window expands from fold to fold. Fold test windows are chronological, but the fold experiments are not independent: later training windows contain periods observed by earlier folds.

## Validation-only ranking

Within each fold, candidates are ranked by:

1. Lower validation estimated operating cost.
2. Higher validation average precision when costs tie.
3. Fewer validation alerts when the preceding values tie.
4. Model name as a deterministic final tie-break.

The cost uses the false-positive and false-negative cost assumptions supplied to the command. They are not empirically verified bank economics. The validation threshold is selected separately for each candidate and fold.

The report's validation_leaderboard summarizes these fold-local ranks. Its overall ordering uses lower mean validation rank, more first-place validation finishes, lower mean validation cost, higher mean validation average precision, and then model name. The model_summary and fold rows also preserve validation metrics, rank standard deviation, median rank, top-rank counts and top-two counts.

This is a model-stability view, not a single champion decision. Mean rank describes relative ordering across the selected folds; it does not establish that the top-ranked model will generalize to a different institution, time period, product or fraud typology.

## Cost-ratio sensitivity

By default the backtest evaluates false-negative / false-positive cost ratios of 10:1, 50:1, 100:1 and 500:1. Set a custom unique positive grid with:

    fraudlens backtest --data data/raw/creditcard.csv --target-column Class --cost-sensitivity-ratios 5,25,100,500

For each ratio, the evaluator normalizes false-positive cost to 1.0 and sets false-negative cost to the ratio. This removes arbitrary currency scale while preserving the relative penalty between missed fraud and false alerts. Each ratio gets a new operating threshold selected from the same calibrated validation scores and the same optional review-capacity constraint. Models are not refitted, and test labels are not used during threshold selection.

Each cost scenario contains fold-level thresholds, validation costs, validation alert volume and rankings. Its leaderboard is built from validation costs, then validation average precision and validation alert count. The report also summarizes model rank stability across all cost scenarios. Test metrics are calculated after each scenario's threshold is frozen; they are included for retrospective reporting only and are not used in any rank.

The output adds walk_forward_backtest_cost_sensitivity.csv with one row per model and ratio. The JSON report includes a cost_sensitivity object with the normalized weights, fold results, per-scenario validation leaderboards and cross-scenario stability summary.

The default grid contains assumptions, not empirically calibrated bank loss functions. A model that ranks well under these ratios is not necessarily optimal under a real institution's fraud-loss, customer-friction, regulatory, recovery and investigator-workload economics. Sensitivity analysis reveals dependence on assumptions; it does not validate the assumptions.

## Entity-disjoint walk-forward evaluation

The default walk-forward backtest is chronological but permits the same account/customer/entity to appear in historical training and later evaluation windows. When recurring entities could make that optimistic, opt into per-fold purging:

    fraudlens backtest --data data/raw/transactions.csv --target-column is_fraud --entity-column account_id --entity-disjoint

The entity identifier is excluded from model features. Within each fold, the splitter examines each entity's timestamp-group span only inside that fold's training-through-test window and assigns it to one of training, calibration, validation or test only when its in-window history does not cross a partition boundary. Entities spanning a boundary are purged from all four partitions for that fold. Test entities whose first in-window group is in that fold's test block are evaluated only on rows inside the fold window. Records after the fold-specific test cutoff do not influence the fold's entity assignment or purge decision.

The fold report records source/retained/purged row and entity counts, partition sizes, the timestamp cutoffs and pairwise entity-overlap counts. Pairwise overlaps must be zero. Raw entity IDs are not included. The backtest fails with a class-support error if purging leaves any required partition without both classes; do not weaken that check to force a result.

This is an intentionally conservative sensitivity analysis. It can discard substantial training data when entities recur across long periods, and the entity population retained by each fold may differ from the normal chronological backtest. Compare both modes and report the sample/purge counts. Disjointness is enforced within each fold's training, calibration, validation and test partitions; folds themselves are not statistically independent, and an entity held out in an earlier fold can become historical training data in a later fold.

The JSON backtest report uses schema version 6 and records the `entity_disjoint` configuration flag. Omitting `--entity-disjoint` preserves the existing chronological walk-forward behavior.

## Time-block and entity-cluster uncertainty

Every fold can report a moving-block bootstrap over contiguous timestamp groups. The default uses 200 replicates and an automatic block length equal to the ceiling of the cube root of the number of distinct test timestamps. Override the block length (measured in distinct timestamp groups, not seconds/minutes) with:

    fraudlens backtest --data data/raw/transactions.csv --target-column is_fraud --time-block-size 30

The bootstrap resamples contiguous runs of timestamp groups with replacement. Rows sharing one timestamp are always kept together. It does not stratify by fraud label: prevalence is allowed to vary across resampled time blocks. A replicate is retained only when it contains at least five positive and five negative examples. At least 80% of requested replicates must satisfy this support rule for percentile intervals to be reported; otherwise the JSON marks the interval as insufficient. At least ten distinct timestamp groups are required.

Intervals are reported for average precision, ROC-AUC, precision, recall, F1, alert rate, fraud rate and estimated operating cost per 1,000 sampled rows. Cost per 1,000 is used because unequal-sized timestamp groups can produce different row counts across block replicates.

The model and threshold are held fixed. The interval is conditional on that fold's held-out test window and does not include estimator-refit variance, calibration variance, validation threshold-selection variance, or between-fold training-history variation. The moving-block bootstrap relies on a locally stable dependence structure within the test window; a regime shift or strong long-range dependence can invalidate that approximation. Treat the bounds as a time-dependence diagnostic, not a universal production confidence interval.

When a stable entity identifier is supplied, FraudLens additionally reports the existing whole-entity cluster bootstrap:

    fraudlens backtest --data data/raw/transactions.csv --target-column is_fraud --entity-column account_id --bootstrap-replicates 1000

The identifier is validated, carried as split metadata and excluded from every model feature matrix. Entity intervals resample whole test entities within negative-only, positive-only and mixed-label cluster-composition strata, conditioning on the observed number of entities in each stratum. At least ten distinct entities are required. This addresses within-entity dependence in the test window, but it does not preserve temporal dependence. It does not make the chronological training and test windows entity-disjoint unless the explicit --entity-disjoint option is enabled. The identifier is used only for resampling metadata, never as a model feature, and raw entity values are not copied into the report.

The report also includes an optional joint time/entity diagnostic when --entity-column is supplied. It uses a crossed moving-time-block/entity-cluster product-weight bootstrap:

1. Draw moving blocks of consecutive timestamp groups with replacement. Every row sharing a timestamp receives the same time-group multiplicity.
2. Draw whole entity clusters with replacement, independently of the time-block draw.
3. Give each transaction the product of its time-group and entity multiplicities: time_group_multiplicity * entity_cluster_multiplicity.
4. Recompute the fixed-threshold metrics with those integer row weights. The bootstrap does not refit the model, recalibrate scores or reselect the threshold.

This is a pigeonhole-style crossed product-weight construction with moving time blocks as one resampling dimension. It is intended to reflect both temporal-block and within-entity dependence in one resampling distribution. It does not guarantee nominal interval coverage for arbitrary dependence, highly unbalanced entity/time incidence, long-memory processes or regime shifts. It is conditional on the observed test window and the fixed fold model/threshold. It does not check that entities are disjoint between historical training and the later test window. Treat the joint bounds as a research diagnostic that needs simulation coverage studies on representative data before model-risk or operational use.

The JSON reports the joint method, time-block length, entity and timestamp-group counts, valid/invalid replicate counts, invalid-replicate reasons, mean resampled row/entity/time-group counts, the product-weight definition and intervals. Raw entity identifiers are never emitted. The existing time-only and entity-only intervals remain separate so analysts can compare the marginal diagnostics with the joint result; do not average or intersect the bounds.

Set --bootstrap-replicates 0 to disable all three resampling diagnostics. A report can also return an insufficient-support status instead of an interval; this is intentional and must not be interpreted as evidence of stability.

## Test metrics are reporting-only

Each fold's test rows are scored only after the estimator, calibrator and threshold have been fitted or selected using earlier windows. Held-out metrics include average precision, ROC-AUC, calibrated Brier/log loss, operating-point precision/recall/F1, alert volume, confusion counts, cost and fixed-capacity capture metrics.

Test metrics are reported in fold_results and summarized in model_summary. They do not influence validation ranks or the validation leaderboard. Do not reorder candidates by test average precision or test cost after inspecting results; doing so converts the test periods into model-selection data.

The calibrator is fitted separately within each fold. The resulting fold probabilities are therefore not pooled into one synthetic probability series. Cross-fold means, standard deviations, minima, maxima and rank frequencies are descriptive stability summaries, not confidence intervals.

## Output files

The CLI writes:

- walk_forward_backtest.json: dataset fingerprint, library versions, configuration, fold windows, class counts, validation metrics and ranks, held-out test metrics, model summaries, validation leaderboard and limitations.
- walk_forward_backtest_summary.csv: one row per model with descriptive test and validation metrics, plus validation rank stability fields.
- walk_forward_backtest_cost_sensitivity.csv: one row per model and configured false-negative/false-positive cost ratio, with validation ranking and test-reporting summaries.

Useful fields in validation_leaderboard include overall_validation_rank, mean_validation_rank, std_validation_rank, median_validation_rank, validation_top_rank_count, validation_top_2_count, validation_estimated_cost_mean and validation_average_precision_mean. Each fold result also includes test_uncertainty.time_block_bootstrap, test_uncertainty.entity_cluster_bootstrap and test_uncertainty.joint_time_entity_bootstrap, with adequacy status and method-specific metadata.

## Interpretation limits

- A few folds are not enough to characterize rare fraud regimes or seasonality.
- Expanding-window folds share historical training observations and must not be treated as independent replications.
- A low fold-to-fold standard deviation is not proof of robustness; it can arise from a narrow or unrepresentative dataset.
- Per-fold calibration may differ as prevalence and score distributions change. Recheck calibration on independently matured labels.
- The public ULB/Kaggle credit-card dataset covers only about two days and uses anonymized PCA features. It cannot establish long-term or production generalization.
- Review capacity and error costs must be supplied and justified by the institution. Sensitivity analysis is required before operational interpretation.
- Backtest scores do not establish causal explanations, criminality, intent, sanctions status or authority to decline a transaction.

For the broader split, uncertainty, threshold, calibration and matured-label monitoring protocol, see EVALUATION_PROTOCOL.md.
