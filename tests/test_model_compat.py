import numpy as np
import pytest

from fraudlens.models import compat
from fraudlens.models.calibration import fit_score_calibrator
from fraudlens.models.factory import build_supervised_models


@pytest.mark.parametrize("c", [0.125, 1.0, 10.0, 1_000_000.0])
def test_logistic_regularization_kwargs_preserve_inverse_strength(c):
    actual = compat.logistic_regularization_kwargs(c)
    if compat._LOGISTIC_REGRESSION_USES_ALPHA:
        assert actual == {"alpha": pytest.approx(1.0 / c)}
    else:
        assert actual == {"C": pytest.approx(c)}


def test_legacy_sklearn_api_uses_inverse_regularization_strength(monkeypatch):
    monkeypatch.setattr(compat, "_LOGISTIC_REGRESSION_USES_ALPHA", False)
    assert compat.logistic_regularization_kwargs(4.0) == {"C": 4.0}


def test_new_sklearn_api_uses_alpha_without_deprecated_c(monkeypatch):
    monkeypatch.setattr(compat, "_LOGISTIC_REGRESSION_USES_ALPHA", True)
    assert compat.logistic_regularization_kwargs(4.0) == {"alpha": 0.25}


@pytest.mark.parametrize("value", [0, -1, float("inf"), float("-inf"), float("nan"), True, "1"])
def test_logistic_regularization_kwargs_reject_invalid_strength(value):
    with pytest.raises(ValueError, match="finite positive number"):
        compat.logistic_regularization_kwargs(value)


def test_model_factory_and_calibrator_use_compatible_regularization_parameters():
    labels = np.array([0, 0, 0, 1, 1, 1])
    model = build_supervised_models(labels)["logistic_regression"]
    classifier = model.named_steps["classifier"]
    calibration = fit_score_calibrator(
        labels,
        np.array([0.1, 0.2, 0.3, 0.7, 0.8, 0.9]),
    )
    calibrator = calibration[-1]
    parameter = "alpha" if compat._LOGISTIC_REGRESSION_USES_ALPHA else "C"
    expected_model = 1.0 if parameter == "alpha" else 1.0
    expected_calibrator = 1.0e-6 if parameter == "alpha" else 1_000_000.0
    assert classifier.get_params()[parameter] == pytest.approx(expected_model)
    assert calibrator.get_params()[parameter] == pytest.approx(expected_calibrator)
