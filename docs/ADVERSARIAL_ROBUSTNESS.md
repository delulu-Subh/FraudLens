# FraudLens adversarial robustness diagnostics

## Purpose and scope

The \`fraudlens robustness\` command measures how a frozen model's scores and fixed-threshold decisions respond to controlled synthetic feature transformations. It is a research/model-risk diagnostic for a labelled evaluation dataset that is separate from the model's training and threshold-selection data.

The command does not train a model, recalibrate probabilities, tune or replace the decision threshold, or claim that a transformed row represents a real transaction. Evaluation labels are held fixed to make score sensitivity measurable. Some transformations can change the meaning of the underlying transaction, so their resulting precision, recall and cost are sensitivity statistics rather than verified real-world fraud-performance estimates.

## Run

First train and validate a model bundle using the normal training workflow. Then prepare a labelled holdout CSV with the exact numeric feature schema in that bundle and a binary fraud target:

    fraudlens robustness --data data/evaluation/holdout.csv --bundle artifacts/model_bundle.joblib --target-column Class

Select a registered model and change the controlled noise levels, one-feature ablations or bounded evasion budget:

    fraudlens robustness --data data/evaluation/holdout.csv --bundle artifacts/model_bundle.joblib --model random_forest --noise-levels 0.01,0.05,0.10 --max-feature-ablations 20 --random-seed 42

The bounded evasion search defaults to a 0.05-IQR per-feature budget, up to 1,000 already-alerted holdout rows, 10 features selected by training-reference IQR, and two coordinate passes. Override these caps explicitly:

    fraudlens robustness --data data/evaluation/holdout.csv --bundle artifacts/model_bundle.joblib --evasion-budget-iqr 0.10 --max-evasion-rows 500 --max-evasion-features 12 --evasion-passes 3

The default model is the bundle champion. The default noise levels are 1% and 5% of the training-reference IQR for each feature. The command writes \`reports/robustness_report.json\`.

## Evaluation protocol

The report uses the model bundle's training-reference sample and its existing operating threshold.

| Scenario | Transformation | Interpretation |
|---|---|---|
| Independent IQR noise | Adds independent Gaussian noise to each feature at configured multiples of its training-reference IQR | Small measurement/feature perturbation sensitivity |
| Training-reference tail clipping | Clips feature values to training-reference 0.5th and 99.5th percentiles | Sensitivity to outlying or clipped inputs |
| Independent feature permutation | Independently shuffles each feature column | Destructive diagnostic that preserves individual marginals but breaks feature relationships |
| Single-feature median ablation | Replaces one feature at a time with its training-reference median | Measures frozen-model dependence on each feature; not causal importance |
| Bounded coordinate evasion | On already-alerted holdout rows, score-query the frozen model at each selected feature's lower/upper endpoint within a small IQR budget and retain score-reducing changes | Measures whether a bounded feature-space change can suppress existing alerts; not a plausible transaction generator |

For every scenario, the report provides average precision, ROC-AUC, precision, recall, F1, confusion counts, alert volume, estimated operating cost and deltas relative to the unmodified evaluation set. Score-drift diagnostics include mean and tail absolute change, Spearman rank correlation, decision-flip rate, fraud alerts lost and new legitimate alerts.

The bounded coordinate-evasion diagnostic starts only from rows that the original frozen model flagged. It selects at most the configured number of rows deterministically, considers up to the configured feature count ordered by descending training-reference IQR, and uses repeated score queries to compare the allowed lower and upper endpoints of each feature. Each feature remains within its original value plus/minus the configured IQR budget and the training-reference 0.5th–99.5th percentile range. If these constraints have no intersection for an out-of-range evaluation value, the feature is left unchanged and counted. Only a candidate that lowers the score is retained. The report gives the evasion rate among sampled baseline-alerted rows, fraud-alert evasion and legitimate-alert suppression separately, feature-change magnitude in IQR units, selected features, passes and query count. The model, calibrator, threshold and labels remain fixed.

The report includes `model_score_kind`: `calibrated_fraud_probability` when the bundle includes a calibrator for the chosen model, otherwise `uncalibrated_model_score`. The report also records that single-feature median ablations are selected by descending training-reference IQR. This is a selection heuristic for stress coverage, not a feature-importance ranking.

The threshold and cost assumptions remain fixed. A changed alert rate is not hidden by selecting a new threshold. The score-ranking correlation is distinct from probability calibration: a high rank correlation does not imply calibrated probabilities.

## Data and leakage controls

- Supply a genuinely separate labelled evaluation dataset. The command validates both classes, requires at least ten positive examples, rejects non-numeric/missing/non-finite model features and uses only the bundle's declared model features plus the target.
- Transaction IDs, account IDs and unused metadata are not passed to the model. The bundle's feature schema is the only model input contract.
- Model estimators, calibrators, thresholds and training-reference samples are read-only for this procedure. The report marks that no model refit, calibration refit or threshold reselection occurred.
- The evaluation dataset receives a content hash. The tool cannot prove row-level disjointness from the training or validation data; the report records \`overlap_with_training_data_verified: false\`. Data owners must verify the holdout lineage.
- Random seeds and perturbation parameters are included in the report so the synthetic transformations can be reproduced.
- No raw transaction identifiers or complete source rows are copied into the report.

## Interpretation limits

The bounded coordinate-evasion result is a feature-space score-query stress test, not a demonstrated real-world fraud bypass. It does not preserve transaction semantics, business constraints, account balances, time order or causal relationships between features. A high measured evasion rate means only that the frozen scoring function can be pushed below its fixed threshold by the specified synthetic feature budget on the sampled rows. A low rate does not establish security against adaptive behavior or compromised data sources.

A synthetic perturbation suite is not a proof of adversarial robustness. An adaptive attacker can change transaction behavior, exploit feature-provider semantics, compromise upstream data, or target workflow controls that this model-only diagnostic cannot represent. Independent permutation intentionally destroys cross-feature structure and should not be mistaken for realistic financial activity.

Labels are held fixed for sensitivity analysis. Clipping, noise, permutation and median ablation may alter a transaction's true meaning; therefore, transformed-set metrics do not establish how a real fraud population would behave. They are not evidence of criminal intent, causal feature importance, fairness, production generalization or authority to decline transactions.

Use representative issuer/processor data, time-separated and entity-aware external evaluation, independently adjudicated labels, and model-risk review before drawing operational conclusions. Human investigation remains mandatory.
