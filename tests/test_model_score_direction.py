import numpy as np

from fraudlens.models import backtest as backtest_module
from fraudlens.models import train as train_module
from fraudlens.scoring import _raw_scores as scoring_raw_scores


class PositiveClassMarginModel:
    def decision_function(self, X):
        return np.asarray([2.5, -1.25, 0.75], dtype=float)


def test_linear_classifier_margins_are_not_inverted_before_calibration():
    model = PositiveClassMarginModel()
    features = np.zeros((3, 1))
    expected = np.array([2.5, -1.25, 0.75])
    np.testing.assert_array_equal(train_module._model_scores(model, features), expected)
    np.testing.assert_array_equal(backtest_module._model_scores(model, features), expected)
    np.testing.assert_array_equal(scoring_raw_scores(model, "linear_svc", features), expected)
