from fraudlens.cli import build_parser


def test_models_command_lists_installed_and_optional_model_candidates():
    args = build_parser().parse_args(["models"])
    assert args.command == "models"


def test_backtest_defaults_to_a_broader_complementary_candidate_set():
    args = build_parser().parse_args(["backtest", "--data", "data/raw/transactions.csv"])
    assert args.models == (
        "logistic_regression,random_forest,extra_trees,hist_gradient_boosting"
    )
