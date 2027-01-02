from fraudlens.cli import build_parser


def test_robustness_cli_defaults_and_customizes_stress_parameters():
    parser = build_parser()
    defaults = parser.parse_args(
        [
            "robustness",
            "--data",
            "data/evaluation/holdout.csv",
        ]
    )
    assert defaults.command == "robustness"
    assert defaults.target_column is None
    assert defaults.model is None
    assert defaults.noise_levels == (0.01, 0.05)
    assert defaults.max_feature_ablations == 20
    assert defaults.evasion_budget_iqr == 0.05
    assert defaults.max_evasion_rows == 1000
    assert defaults.max_evasion_features == 10
    assert defaults.evasion_passes == 2
    assert defaults.random_seed == 42
    assert defaults.output == "reports/robustness_report.json"

    custom = parser.parse_args(
        [
            "robustness",
            "--data",
            "data/evaluation/holdout.csv",
            "--bundle",
            "artifacts/model_bundle.joblib",
            "--target-column",
            "is_fraud",
            "--model",
            "random_forest",
            "--noise-levels",
            "0.02,0.08",
            "--max-feature-ablations",
            "12",
            "--evasion-budget-iqr",
            "0.10",
            "--max-evasion-rows",
            "400",
            "--max-evasion-features",
            "8",
            "--evasion-passes",
            "3",
            "--random-seed",
            "17",
        ]
    )
    assert custom.target_column == "is_fraud"
    assert custom.model == "random_forest"
    assert custom.noise_levels == (0.02, 0.08)
    assert custom.max_feature_ablations == 12
    assert custom.evasion_budget_iqr == 0.10
    assert custom.max_evasion_rows == 400
    assert custom.max_evasion_features == 8
    assert custom.evasion_passes == 3
    assert custom.random_seed == 17


def test_robustness_cli_rejects_invalid_evasion_passes():
    import pytest

    with pytest.raises(SystemExit):
        build_parser().parse_args(
            [
                "robustness",
                "--data",
                "data/evaluation/holdout.csv",
                "--evasion-passes",
                "4",
            ]
        )


def test_robustness_cli_rejects_invalid_noise_levels():
    import pytest

    for value in ("0", "-0.1", "1.1", "nan", "0.02,0.02", "0.01,,0.05"):
        with pytest.raises(SystemExit):
            build_parser().parse_args(
                [
                    "robustness",
                    "--data",
                    "data/evaluation/holdout.csv",
                    "--noise-levels",
                    value,
                ]
            )
