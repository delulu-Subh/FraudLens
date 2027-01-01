from fraudlens.cli import build_parser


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
