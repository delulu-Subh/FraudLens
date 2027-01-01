# Model evaluation protocol

## Problem framing

Fraud detection is a rare-event decision problem with a finite investigator capacity. The useful question is not “How accurate is the classifier?” It is “At an agreed review capacity and cost profile, how many frauds are captured, how many legitimate transactions are interrupted, and what workload does the system create?”

## Data partitioning

The pipeline uses chronological splits when `Time` is present:

- 60% earliest rows: training.
- Next 20%: validation and threshold selection.
- Latest 20%: final test evaluation.

For datasets without a time field, a stratified random split is used and clearly labelled as a fallback. A production evaluation should use entity-aware and time-aware backtesting, preserve label-maturation windows, and prevent the same card/account/customer from leaking across partitions where applicable.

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

## Threshold optimization

The threshold is selected over validation scores by minimizing the configured operating cost. A review-capacity constraint can disallow thresholds that produce too many alerts. The selected threshold is frozen before the test set is evaluated.

The supplied costs are assumptions, not empirically estimated loss. Run a sensitivity grid. For example, vary false-negative / false-positive cost ratios across 10:1, 50:1, 100:1, and 500:1, and vary review capacity. Report whether model ranking and threshold behaviour change.

## Required experiment table for the final portfolio

| Experiment | Split / policy | Models | Primary outputs |
|---|---|---|---|
| Baseline | Chronological | Logistic Regression | AP, precision, recall, alert rate, cost |
| Tree models | Same split | Random Forest, XGBoost | AP lift vs baseline, workload, error counts |
| Anomaly detection | Legitimate-only fit | Isolation Forest, MLP autoencoder | AP, capture at fixed alert rate, false-alert load |
| Cost sensitivity | Same validation/test periods | Champion candidates | Threshold and cost under each ratio |
| Capacity constraint | Fixed alert budgets | All score models | Recall at top 0.1%, 0.25%, 0.5%, 1% |
| Drift stress | Shifted features | Champion | PSI, score distribution, alerts, later labelled performance |

## Reporting rules

1. Report fraud prevalence in each partition.
2. Compare model performance at a fixed threshold policy and at a fixed alert budget. Use the `fraudlens plot` command for held-out PR curves and the champion confusion matrix.
3. Include PR curve and confusion matrix for the chosen operating point.
4. Never imply synthetic demo performance is benchmark performance.
5. Never state raw anomaly outputs are calibrated probabilities.
6. Record random seeds, feature list, library versions, data hash, and split boundaries for reproducibility.
7. Do not promote the best test score after trying many configurations; use validation for model choice and reserve test data for a final estimate.
