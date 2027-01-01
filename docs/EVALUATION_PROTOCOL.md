# Model evaluation protocol

## Problem framing

Fraud detection is a rare-event decision problem with a finite investigator capacity. The useful question is not “How accurate is the classifier?” It is “At an agreed review capacity and cost profile, how many frauds are captured, how many legitimate transactions are interrupted, and what workload does the system create?”

## Data partitioning

The pipeline uses chronological splits when Time is present:

- 60% earliest rows: training.
- Next 20%: validation and threshold selection.
- Latest 20%: final test evaluation.

For datasets without a time field, a stratified random split is used and clearly labelled as a fallback. A production evaluation should use entity-aware and time-aware backtesting, preserve label-maturation windows, and prevent the same card/account/customer from leaking across partitions where applicable.

## Expanding-window walk-forward backtesting

The backtest command builds multiple chronological folds without splitting equal timestamp groups. Each fold uses an expanding historical training period, a later validation period for selecting the cost threshold, and a still-later test period for evaluation. Prior periods can enter the training history of subsequent folds only after they would have become observable.

Run it with:

~~~powershell
fraudlens backtest --data data/raw/creditcard.csv --target-column Class --folds 3 --min-train-fraction 0.50 --models logistic_regression,random_forest
~~~

The report includes fold-level dates, class counts, thresholds, validation costs, held-out metrics, and per-model mean, standard deviation, minimum, and maximum across folds. This is a stability diagnostic, not an IID confidence interval: folds are dependent because the historical windows overlap. The Kaggle benchmark covers only two days, so this backtest cannot establish performance across seasons, customer lifecycles, or changing fraud campaigns.

## Primary and secondary measures

- **Average precision (AP / PR-AUC):** primary ranking metric under severe imbalance. State the convention used; this project uses sklearn.metrics.average_precision_score.
- **Precision:** fraction of alerts that are fraud among reviewed alerts.
- **Recall:** fraction of all labelled fraud captured by the alert threshold.
- **F1:** a single operating-point harmonic mean, secondary to the cost/capacity view.
- **ROC-AUC:** secondary ranking measure; it can look optimistic under extreme imbalance.
- **Alert volume / alert rate:** review workload.
- **Precision@K / Recall@K:** capture quality at fixed percentage budgets (0.1%, 0.25%, 0.5%, 1%, and 2%) and absolute review budgets (top 10, 25, 50, 100, 250, and 500 transactions). Absolute budgets represent the number of cases an investigation team could review in the test window.
- **TP / FP / TN / FN:** expose the operational error types.
- **Estimated cost:** FP × false_positive_cost + FN × false_negative_cost.

## Uncertainty intervals

The report computes 95% stratified row-bootstrap percentile intervals for average precision, operating-point precision and recall, estimated operating cost, and top-1% precision/recall. Each replicate samples positive and negative rows separately with replacement, preserving the observed number of each class. This makes the intervals reproducible and avoids replicates with no fraud cases, but it conditions on the observed test-set prevalence.

These intervals are not a correction for temporal dependence, repeated cards/accounts/customers, or a short observation window. The Kaggle dataset spans only two days, so row-bootstrap intervals can understate uncertainty under dependence. Stronger evidence requires multiple chronological holdout windows and, where entity identifiers exist, customer/card-aware or time-block resampling. Treat the intervals as a diagnostic, not a guarantee about future performance.

The training_manifest.json records the training run ID, source file hash (when training from a file), canonical dataset hash, feature/target contract, class counts, split boundaries, model parameters, package versions, random seed, cost assumptions, review capacity, and bootstrap settings.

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
2. Compare model performance at a fixed threshold policy and at a fixed alert budget. Use the fraudlens plot command for held-out test PR curves and the champion confusion matrix.
3. Include PR curve and confusion matrix for the chosen operating point, plus absolute top-K capture at relevant investigator budgets.
4. Never imply synthetic demo performance is benchmark performance.
5. Never state raw anomaly outputs are calibrated probabilities.
6. Record random seeds, feature list, library versions, data hash, and split boundaries for reproducibility.
7. Do not promote the best test score after trying many configurations; use validation for model choice and reserve test data for a final estimate.
