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


def test_absolute_review_budgets_report_capture_and_precision():
    y = np.array([1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0])
    scores = np.array([0.99, 0.98, 0.97, 0.96, 0.95, 0.94, 0.93, 0.92, 0.91, 0.90, 0.89, 0.88])
    metrics = evaluate_scores(y, scores, 0.5)
    assert metrics["alerts_at_10"] == 10
    assert metrics["frauds_captured_at_10"] == 3
    assert metrics["precision_at_10"] == 0.3
    assert metrics["recall_at_10"] == 1.0
    assert metrics["alerts_at_500"] == len(y)


def test_bootstrap_intervals_are_reproducible_and_well_formed():
    from fraudlens.metrics import bootstrap_metric_intervals

    y = np.array([0] * 90 + [1] * 10)
    scores = np.linspace(0.0, 1.0, len(y))
    first = bootstrap_metric_intervals(y, scores, 0.8, n_bootstrap=30, random_state=17)
    second = bootstrap_metric_intervals(y, scores, 0.8, n_bootstrap=30, random_state=17)
    assert first == second
    assert set(first) == {
        "average_precision", "precision", "recall", "estimated_operating_cost",
        "precision_at_1_0pct", "recall_at_1_0pct",
    }
    for interval in first.values():
        assert interval["replicates"] == 30
        assert interval["lower"] <= interval["upper"]


def test_bootstrap_requires_both_classes():
    import pytest

    from fraudlens.metrics import bootstrap_metric_intervals

    with pytest.raises(ValueError, match="both binary classes"):
        bootstrap_metric_intervals([0, 0, 0], [0.1, 0.2, 0.3], 0.2, n_bootstrap=10)
