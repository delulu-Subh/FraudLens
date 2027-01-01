import numpy as np
import pytest

from fraudlens.metrics import evaluate_calibration
from fraudlens.models.calibration import apply_score_calibrator, fit_score_calibrator


def test_sigmoid_calibrator_learns_probability_mapping_from_separate_scores():
    rng = np.random.default_rng(31)
    raw_scores = rng.normal(size=5_000)
    true_probability = 1.0 / (1.0 + np.exp(-(-1.2 + 1.7 * raw_scores)))
    labels = rng.binomial(1, true_probability)
    calibrator = fit_score_calibrator(labels, raw_scores, random_state=17)
    probabilities = apply_score_calibrator(calibrator, raw_scores)
    assert np.isfinite(probabilities).all()
    assert np.all((probabilities >= 0.0) & (probabilities <= 1.0))
    order = np.argsort(raw_scores)
    assert np.all(np.diff(probabilities[order]) >= 0.0)
    assert np.mean((probabilities - labels) ** 2) < np.mean(
        (np.clip(raw_scores, 0.0, 1.0) - labels) ** 2
    )


def test_calibration_metrics_report_proper_scores_and_reliability_bins():
    labels = np.array([0, 0, 1, 1, 0, 1])
    probabilities = np.array([0.05, 0.20, 0.70, 0.90, 0.35, 0.80])
    result = evaluate_calibration(labels, probabilities, n_bins=5)
    assert 0.0 <= result["brier_score"] <= 1.0
    assert result["log_loss"] > 0.0
    assert 0.0 <= result["expected_calibration_error"] <= 1.0
    assert 0.0 <= result["max_calibration_error"] <= 1.0
    assert sum(bucket["count"] for bucket in result["calibration_bins"]) == len(labels)


@pytest.mark.parametrize(
    "labels,scores",
    [
        ([0, 0, 0], [0.1, 0.2, 0.3]),
        ([0, 1], [0.1, float("nan")]),
        ([0, 1], [0.1]),
    ],
)
def test_calibrator_rejects_invalid_calibration_data(labels, scores):
    with pytest.raises(ValueError):
        fit_score_calibrator(labels, scores)


def test_calibration_evaluation_rejects_out_of_range_probabilities():
    with pytest.raises(ValueError, match="within"):
        evaluate_calibration([0, 1], [-0.1, 1.1])
