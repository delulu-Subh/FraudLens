---
name: fraud-model-evaluation
description: Use when changing or reviewing FraudLens training, threshold selection, calibration, score semantics, drift, shadow models, delayed labels or performance reporting.
---

# Fraud model evaluation
1. State label definition, transaction unit, feature-availability time, event-time semantics, population and decision context.
2. Use chronological/entity-aware partitions. Keep estimator fitting, probability calibration, threshold selection and final test disjoint. Never tune on final test.
3. Report prevalence and Average Precision/PR-AUC as a primary ranking measure; add precision, recall, alert rate, review capacity, confusion counts, assumed cost, ROC-AUC, Brier/log-loss and calibration diagnostics as appropriate.
4. Compare at fixed alert budgets as well as the chosen threshold. Report fraud capture and legitimate-alert workload.
5. Calibrate each model only on the dedicated calibration partition. Never call raw Isolation Forest or autoencoder scores calibrated fraud probabilities.
6. Evaluate multiple chronological windows, entity groups and matured-label cohorts. Report coverage and label delay.
7. Keep shadow predictions separate from champion decisions. Promotion must use immutable evidence and existing governance role separation.
8. Stress cost assumptions and reviewer capacity; state that illustrative costs are not measured bank economics.
9. Distinguish feature/score drift from demonstrated performance degradation; use matured labels for outcome evaluation.
10. Record data fingerprint, features/exclusions, split dates, seeds, package versions, parameters and artifact ID.

Agents may explain stored evidence and identify missing analyses. Deterministic evaluation remains authoritative.
