"""Compatibility helpers for scikit-learn API transitions."""

from __future__ import annotations

import inspect
import math
from numbers import Real

from sklearn.linear_model import LogisticRegression

_LOGISTIC_REGRESSION_PARAMETERS = inspect.signature(LogisticRegression).parameters
_LOGISTIC_REGRESSION_USES_ALPHA = "alpha" in _LOGISTIC_REGRESSION_PARAMETERS


def logistic_regularization_kwargs(c: float) -> dict[str, float]:
    """Map inverse regularization strength C to the installed sklearn API.

    scikit-learn 1.10 introduced alpha=1/C and deprecated C. Earlier
    supported releases only accept C. This preserves the same regularization
    strength across the project's supported scikit-learn version range.
    """
    if isinstance(c, bool) or not isinstance(c, Real) or not math.isfinite(c) or c <= 0:
        raise ValueError("Logistic regression C must be a finite positive number.")
    strength = float(c)
    if _LOGISTIC_REGRESSION_USES_ALPHA:
        return {"alpha": 1.0 / strength}
    return {"C": strength}
