import numpy as np

from fraudlens.metrics import choose_cost_threshold, evaluate_scores


def test_metrics_reports_pr_auc_and_cost_components():
    y = np.array([0, 0, 1, 1])
    scores = np.array([0.1, 0.8, 0.7, 0.9])
    metrics = evaluate_scores(y, scores, 0.75, false_positive_cost=4, false_negative_cost=100)
    assert metrics["true_positives"] == 1
    assert metrics["false_positives"] == 1
    assert metrics["false_negatives"] == 1
    assert metrics["estimated_operating_cost"] == 104
    assert 0 <= metrics["average_precision"] <= 1


def test_cost_threshold_returns_a_validation_operating_point():
    y = np.array([0, 0, 0, 0, 1, 1])
    scores = np.array([0.05, 0.1, 0.2, 0.8, 0.7, 0.9])
    threshold, metrics = choose_cost_threshold(y, scores, 5, 100)
    assert 0 <= threshold <= 1
    assert metrics["estimated_operating_cost"] >= 0


def test_review_capacity_is_respected():
    y = np.array([0, 0, 0, 1, 1])
    scores = np.array([0.1, 0.2, 0.3, 0.8, 0.9])
    _, metrics = choose_cost_threshold(y, scores, 1, 100, review_capacity=1)
    assert metrics["alerts"] <= 1


def test_threshold_sweep_matches_brute_force_cost_minimum():
    y = np.array([0, 1, 0, 0, 1, 0, 1, 0])
    scores = np.array([0.1, 0.9, 0.2, 0.7, 0.8, 0.3, 0.6, 0.4])
    threshold, actual = choose_cost_threshold(y, scores, 7, 90)
    candidates = np.unique(np.r_[scores, np.nextafter(scores.max(), np.inf)])
    expected_costs = [
        evaluate_scores(y, scores, candidate, 7, 90)["estimated_operating_cost"]
        for candidate in candidates
    ]
    assert actual["estimated_operating_cost"] == min(expected_costs)
    assert threshold in candidates
