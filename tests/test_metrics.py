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



def test_time_block_bootstrap_is_reproducible_and_preserves_timestamp_groups():
    from fraudlens.metrics import time_block_bootstrap_metric_intervals

    rng = np.random.default_rng(81)
    times = np.repeat(np.arange(120), 20)
    y = rng.binomial(1, 0.12, size=len(times))
    scores = np.clip(0.08 + 0.82 * y + rng.normal(0.0, 0.22, size=len(times)), 0.0, 1.0)
    permutation = rng.permutation(len(times))

    first = time_block_bootstrap_metric_intervals(
        y[permutation],
        scores[permutation],
        0.55,
        times[permutation],
        n_bootstrap=50,
        random_state=91,
        block_size=6,
    )
    second = time_block_bootstrap_metric_intervals(
        y[permutation],
        scores[permutation],
        0.55,
        times[permutation],
        n_bootstrap=50,
        random_state=91,
        block_size=6,
    )

    assert first == second
    assert first["status"] == "available"
    assert first["method"] == "moving_block_bootstrap_timestamp_groups"
    assert first["resampling_unit"] == "contiguous_timestamp_group_blocks"
    assert first["timestamp_group_count"] == 120
    assert first["time_block_size"] == 6
    assert first["valid_replicates"] >= 40
    assert first["class_prevalence_conditioned"] is False
    assert first["accounts_for_entity_cluster_dependence"] is False
    assert set(first["intervals"]) == {
        "average_precision",
        "roc_auc",
        "precision",
        "recall",
        "f1",
        "alert_rate",
        "fraud_rate",
        "estimated_operating_cost_per_1000_rows",
    }
    for interval in first["intervals"].values():
        assert interval["lower"] <= interval["upper"]
        assert interval["valid_replicates"] >= 40


def test_time_block_bootstrap_reports_insufficient_timestamp_groups():
    from fraudlens.metrics import time_block_bootstrap_metric_intervals

    result = time_block_bootstrap_metric_intervals(
        [0, 1] * 20,
        np.linspace(0.0, 1.0, 40),
        0.5,
        np.repeat(np.arange(8), 5),
        n_bootstrap=30,
    )
    assert result["status"] == "insufficient_timestamp_groups"
    assert result["timestamp_group_count"] == 8
    assert result["intervals"] == {}


def test_time_block_bootstrap_rejects_invalid_group_alignment_and_block_size():
    import pytest

    from fraudlens.metrics import time_block_bootstrap_metric_intervals

    y = np.array([0, 1] * 50)
    scores = np.linspace(0.0, 1.0, len(y))
    times = np.repeat(np.arange(20), 5)
    with pytest.raises(ValueError, match="matching y_true"):
        time_block_bootstrap_metric_intervals(y, scores, 0.5, times[:-1], n_bootstrap=30)
    with pytest.raises(ValueError, match="cannot exceed"):
        time_block_bootstrap_metric_intervals(y, scores, 0.5, times, n_bootstrap=30, block_size=21)
    missing = times.astype(object)
    missing[0] = None
    with pytest.raises(ValueError, match="must not contain missing"):
        time_block_bootstrap_metric_intervals(y, scores, 0.5, missing, n_bootstrap=30)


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


def make_entity_cluster_sample():
    labels = []
    scores = []
    groups = []
    for entity in range(12):
        entity_id = f"entity-{entity:02d}"
        if entity < 4:
            entity_labels = [0, 0, 0]
            entity_scores = [0.05 + entity * 0.01, 0.25, 0.35]
        elif entity < 8:
            entity_labels = [1, 1, 1]
            entity_scores = [0.65, 0.75 + entity * 0.01, 0.95]
        else:
            entity_labels = [0, 1, 0, 1]
            entity_scores = [0.15, 0.85, 0.30, 0.90]
        labels.extend(entity_labels)
        scores.extend(entity_scores)
        groups.extend([entity_id] * len(entity_labels))
    return np.asarray(labels), np.asarray(scores), np.asarray(groups)


def test_entity_cluster_bootstrap_is_reproducible_and_preserves_cluster_strata():
    from fraudlens.metrics import bootstrap_metric_intervals

    y, scores, groups = make_entity_cluster_sample()
    first = bootstrap_metric_intervals(
        y,
        scores,
        0.7,
        n_bootstrap=40,
        random_state=23,
        groups=groups,
    )
    second = bootstrap_metric_intervals(
        y,
        scores,
        0.7,
        n_bootstrap=40,
        random_state=23,
        groups=groups,
    )

    assert first == second
    assert set(first) == {
        "average_precision",
        "precision",
        "recall",
        "estimated_operating_cost",
        "precision_at_1_0pct",
        "recall_at_1_0pct",
    }
    for interval in first.values():
        assert interval["resampling_unit"] == "entity_cluster"
        assert interval["entity_clusters"] == 12
        assert interval["cluster_strata"] == {
            "negative_only": 4,
            "positive_only": 4,
            "mixed": 4,
        }
        assert interval["conditional_on_cluster_class_composition"] is True
        assert interval["replicates"] == 40
        assert interval["lower"] <= interval["upper"]


def test_row_bootstrap_reports_its_conditional_resampling_unit():
    from fraudlens.metrics import bootstrap_metric_intervals

    y = np.array([0] * 20 + [1] * 5)
    scores = np.linspace(0.0, 1.0, len(y))
    intervals = bootstrap_metric_intervals(y, scores, 0.7, n_bootstrap=8)
    assert all(item["resampling_unit"] == "row" for item in intervals.values())
    assert all(item["conditional_on_test_class_counts"] is True for item in intervals.values())


def test_entity_cluster_bootstrap_rejects_missing_or_insufficient_group_ids():
    import pytest

    from fraudlens.metrics import bootstrap_metric_intervals

    y, scores, groups = make_entity_cluster_sample()
    with pytest.raises(ValueError, match="one-dimensional array matching"):
        bootstrap_metric_intervals(y, scores, 0.7, n_bootstrap=5, groups=groups[:-1])
    missing = groups.astype(object)
    missing[0] = None
    with pytest.raises(ValueError, match="non-empty strings or finite numeric"):
        bootstrap_metric_intervals(y, scores, 0.7, n_bootstrap=5, groups=missing)
    with pytest.raises(ValueError, match="at least 10 distinct entities"):
        bootstrap_metric_intervals(
            y[:18],
            scores[:18],
            0.7,
            n_bootstrap=5,
            groups=np.repeat(["entity-a", "entity-b", "entity-c"], 6),
        )
