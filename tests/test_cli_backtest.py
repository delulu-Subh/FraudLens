from fraudlens.cli import build_parser


def test_backtest_cli_defaults_to_multiple_complementary_models():
    args = build_parser().parse_args(["backtest", "--data", "data/raw/creditcard.csv"])
    assert args.models == (
        "logistic_regression,random_forest,extra_trees,hist_gradient_boosting"
    )



def test_backtest_cli_defaults_and_accepts_cost_sensitivity_ratios():
    parser = build_parser()
    defaults = parser.parse_args(["backtest", "--data", "data/raw/creditcard.csv"])
    assert defaults.cost_sensitivity_ratios == [10.0, 50.0, 100.0, 500.0]

    custom = parser.parse_args(
        [
            "backtest",
            "--data",
            "data/raw/creditcard.csv",
            "--cost-sensitivity-ratios",
            "5,25,100",
        ]
    )
    assert custom.cost_sensitivity_ratios == [5.0, 25.0, 100.0]


def test_backtest_cli_rejects_invalid_cost_sensitivity_ratios():
    import pytest

    with pytest.raises(SystemExit):
        build_parser().parse_args(
            [
                "backtest",
                "--data",
                "data/raw/creditcard.csv",
                "--cost-sensitivity-ratios",
                "10,0,100",
            ]
        )



def test_backtest_cli_exposes_time_and_entity_uncertainty_options():
    args = build_parser().parse_args(
        [
            "backtest",
            "--data",
            "data/raw/creditcard.csv",
            "--entity-column",
            "account_id",
            "--bootstrap-replicates",
            "300",
            "--time-block-size",
            "12",
            "--entity-disjoint",
        ]
    )
    assert args.entity_column == "account_id"
    assert args.entity_disjoint is True
    assert args.bootstrap_replicates == 300
    assert args.time_block_size == 12


def test_backtest_cli_defaults_uncertainty_to_200_replicates_and_automatic_blocks():
    args = build_parser().parse_args(["backtest", "--data", "data/raw/creditcard.csv"])
    assert args.bootstrap_replicates == 200
    assert args.time_block_size is None


def test_models_cli_exposes_candidate_inventory():
    args = build_parser().parse_args(["models"])
    assert args.command == "models"


def test_backtest_cli_exposes_expanding_window_controls():
    args = build_parser().parse_args(
        [
            "backtest",
            "--data",
            "data/raw/creditcard.csv",
            "--folds",
            "4",
            "--models",
            "logistic_regression,random_forest",
            "--min-train-fraction",
            "0.45",
        ]
    )
    assert args.command == "backtest"
    assert args.folds == 4
    assert args.models == "logistic_regression,random_forest"
    assert args.min_train_fraction == 0.45



def test_monitor_label_drift_cli_supports_scheduled_all_tenant_runs():
    args = build_parser().parse_args(
        [
            "monitor-label-drift",
            "--all-active-tenants",
            "--cohort-count",
            "8",
            "--cohort-days",
            "7",
            "--dispatch-batch-size",
            "40",
        ]
    )
    assert args.command == "monitor-label-drift"
    assert args.all_active_tenants is True
    assert args.tenant_id is None
    assert args.cohort_count == 8
    assert args.cohort_days == 7
    assert args.dispatch_batch_size == 40


def test_monitor_label_drift_cli_accepts_multiple_explicit_tenants():
    args = build_parser().parse_args(
        [
            "monitor-label-drift",
            "--tenant-id",
            "3",
            "--tenant-id",
            "8",
        ]
    )
    assert args.all_active_tenants is False
    assert args.tenant_id == [3, 8]



def test_monitoring_notification_dispatch_cli_is_separate_from_evaluation():
    args = build_parser().parse_args(
        [
            "dispatch-monitoring-notifications",
            "--all-active-tenants",
            "--batch-size",
            "40",
        ]
    )
    assert args.command == "dispatch-monitoring-notifications"
    assert args.all_active_tenants is True
    assert args.tenant_id is None
    assert args.batch_size == 40


def test_train_cli_accepts_entity_column_for_cluster_bootstrap():
    args = build_parser().parse_args(
        [
            "train",
            "--data",
            "data/raw/transactions.csv",
            "--entity-column",
            "customer_ref",
        ]
    )
    assert args.command == "train"
    assert args.entity_column == "customer_ref"
