"""Independent sigmoid probability calibration for fraud-risk model scores."""

from __future__ import annotations

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from fraudlens.models.compat import logistic_regularization_kwargs


def _validated_scores(y_true, scores) -> tuple[np.ndarray, np.ndarray]:
    labels = np.asarray(y_true, dtype=int)
    values = np.asarray(scores, dtype=float)
    if labels.ndim != 1 or values.ndim != 1 or len(labels) != len(values) or len(labels) == 0:
        raise ValueError(
            "Calibration labels and scores must be one-dimensional arrays of equal, non-zero length."
        )
    if not np.isfinite(values).all():
        raise ValueError("Calibration scores must be finite.")
    if not np.isin(labels, [0, 1]).all() or len(np.unique(labels)) != 2:
        raise ValueError("The calibration partition must contain both binary classes 0 and 1.")
    return labels, values


def fit_score_calibrator(y_true, raw_scores, *, random_state: int = 42):
    """Fit a Platt-style sigmoid mapping using only a dedicated calibration partition.

    The calibrator is not class-weighted: predicted probabilities should reflect
    observed calibration prevalence rather than an artificially balanced class prior.
    The raw estimator is never refitted on the calibration rows.
    """
    if random_state < 0:
        raise ValueError("random_state must be non-negative.")
    labels, values = _validated_scores(y_true, raw_scores)
    calibrator = make_pipeline(
        StandardScaler(),
        LogisticRegression(
            **logistic_regularization_kwargs(1_000_000.0),
            solver="lbfgs",
            max_iter=2_000,
            random_state=random_state,
        ),
    )
    calibrator.fit(values.reshape(-1, 1), labels)
    return calibrator


def apply_score_calibrator(calibrator, raw_scores) -> np.ndarray:
    """Map finite one-dimensional model scores to validated probabilities."""
    values = np.asarray(raw_scores, dtype=float)
    if values.ndim != 1 or len(values) == 0 or not np.isfinite(values).all():
        raise ValueError("Raw scores to calibrate must be a non-empty finite one-dimensional array.")
    if not hasattr(calibrator, "predict_proba"):
        raise TypeError("Score calibrator must expose predict_proba.")
    probabilities = np.asarray(
        calibrator.predict_proba(values.reshape(-1, 1))[:, 1], dtype=float
    )
    if (
        probabilities.shape != values.shape
        or not np.isfinite(probabilities).all()
        or np.any(probabilities < 0.0)
        or np.any(probabilities > 1.0)
    ):
        raise ValueError("Calibrator returned invalid fraud probabilities.")
    return probabilities
