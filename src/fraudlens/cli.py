"""Command-line interface for FraudLens."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

from fraudlens.config import Settings, ensure_project_dirs
from fraudlens.data.loader import read_transactions
from fraudlens.demo_data import write_demo_transactions
from fraudlens.drift import compare_drift
from fraudlens.models.backtest import run_walk_forward_backtest
from fraudlens.models.train import train_and_evaluate
from fraudlens.scoring import load_bundle, score_dataframe
from fraudlens.simulator import run_simulator


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="fraudlens", description="Fraud scoring and investigation platform")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo-data", help="Generate synthetic smoke-test data")
    demo.add_argument("--output", default="data/raw/demo_transactions.csv")
    demo.add_argument("--rows", type=int, default=12000)
    demo.add_argument("--fraud-rate", type=float, default=0.015)

    train = sub.add_parser("train", help="Train supervised and anomaly-detection baselines")
    train.add_argument("--data", required=True)
    train.add_argument("--target-column", default=None)
    train.add_argument("--exclude-columns", default="", help="Comma-separated leakage/ID columns to exclude")
    train.add_argument("--output", default="artifacts/model_bundle.joblib")
    train.add_argument("--false-positive-cost", type=float, default=5.0)
    train.add_argument("--false-negative-cost", type=float, default=500.0)
    train.add_argument("--review-capacity", type=int, default=None)
    train.add_argument("--skip-autoencoder", action="store_true")
    train.add_argument("--random-seed", type=int, default=42, help="Seed for splitting and model training")
    train.add_argument("--bootstrap-replicates", type=int, default=200, help="Test-set bootstrap replicates; use 0 to disable")

    backtest = sub.add_parser("backtest", help="Run expanding-window chronological backtesting")
    backtest.add_argument("--data", required=True)
    backtest.add_argument("--target-column", default=None)
    backtest.add_argument("--exclude-columns", default="", help="Comma-separated leakage/ID columns to exclude")
    backtest.add_argument("--time-column", default="Time")
    backtest.add_argument("--folds", type=int, default=3)
    backtest.add_argument("--min-train-fraction", type=float, default=0.50)
    backtest.add_argument("--models", default="logistic_regression,random_forest", help="Comma-separated model names")
    backtest.add_argument("--include-isolation-forest", action="store_true")
    backtest.add_argument("--false-positive-cost", type=float, default=5.0)
    backtest.add_argument("--false-negative-cost", type=float, default=500.0)
    backtest.add_argument("--review-capacity", type=int, default=None)
    backtest.add_argument("--random-seed", type=int, default=42)
    backtest.add_argument("--output", default="reports/walk_forward_backtest.json")

    score = sub.add_parser("score", help="Score a CSV and rank transactions for investigation")
    score.add_argument("--data", required=True)
    score.add_argument("--bundle", default="artifacts/model_bundle.joblib")
    score.add_argument("--model", default=None)
    score.add_argument("--output", default="reports/scored_transactions.csv")

    drift = sub.add_parser("drift", help="Compare current feature distributions with a reference CSV")
    drift.add_argument("--reference", required=True)
    drift.add_argument("--current", required=True)
    drift.add_argument("--bundle", default="artifacts/model_bundle.joblib")
    drift.add_argument("--output", default="reports/drift_report.csv")

    plot = sub.add_parser("plot", help="Create PR-curve and champion confusion-matrix plots")
    plot.add_argument("--bundle", default="artifacts/model_bundle.joblib")
    plot.add_argument("--output-dir", default="reports")

    serve = sub.add_parser("serve", help="Start the Flask investigator UI")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=5000)
    serve.add_argument("--debug", action="store_true")

    simulate = sub.add_parser("simulate", help="Send synthetic transactions to the real-time scoring API")
    simulate.add_argument("--bundle", default="artifacts/model_bundle.joblib")
    simulate.add_argument("--api-url", default="http://127.0.0.1:5000")
    simulate.add_argument("--count", type=int, default=100, help="Number of events; 0 runs until Ctrl+C")
    simulate.add_argument("--interval", type=float, default=1.0, help="Seconds between events")
    simulate.add_argument("--anomaly-rate", type=float, default=0.05, help="Share with injected synthetic anomalies")
    simulate.add_argument("--seed", type=int, default=42)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    ensure_project_dirs(Settings.from_env())

    if args.command == "demo-data":
        path = write_demo_transactions(args.output, args.rows, args.fraud_rate)
        print(f"Synthetic demo data written to {path}")
        return

    if args.command == "train":
        frame = read_transactions(args.data)
        report = train_and_evaluate(
            frame,
            args.output,
            target_column=args.target_column,
            false_positive_cost=args.false_positive_cost,
            false_negative_cost=args.false_negative_cost,
            review_capacity=args.review_capacity,
            include_autoencoder=not args.skip_autoencoder,
            exclude_columns=[name.strip() for name in args.exclude_columns.split(",") if name.strip()],
            random_state=args.random_seed,
            bootstrap_replicates=args.bootstrap_replicates,
            source_path=args.data,
        )
        print(json.dumps(report, indent=2, default=list))
        return

    if args.command == "backtest":
        frame = read_transactions(args.data)
        models = [name.strip() for name in args.models.split(",") if name.strip()]
        report = run_walk_forward_backtest(
            frame,
            target_column=args.target_column,
            exclude_columns=[name.strip() for name in args.exclude_columns.split(",") if name.strip()],
            time_column=args.time_column,
            n_splits=args.folds,
            min_train_fraction=args.min_train_fraction,
            model_names=models,
            include_isolation_forest=args.include_isolation_forest,
            false_positive_cost=args.false_positive_cost,
            false_negative_cost=args.false_negative_cost,
            review_capacity=args.review_capacity,
            random_state=args.random_seed,
        )
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2, default=list), encoding="utf-8")
        summary_path = output.with_name(f"{output.stem}_summary.csv")
        pd.DataFrame(report["model_summary"]).to_csv(summary_path, index=False)
        print(f"Walk-forward report written to {output}")
        print(f"Model summary written to {summary_path}")
        print(pd.DataFrame(report["model_summary"]).to_string(index=False))
        return

    if args.command == "score":
        frame = read_transactions(args.data)
        result = score_dataframe(frame, load_bundle(args.bundle), args.model)
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        result.to_csv(output, index=False)
        print(f"Scored {len(result)} transactions. Output: {output}")
        print(result[["rank", "model_score", "risk_percentile", "risk_tier"]].head(10).to_string(index=False))
        return

    if args.command == "drift":
        bundle = load_bundle(args.bundle)
        features = bundle["feature_columns"]
        reference = read_transactions(args.reference)[features]
        current = read_transactions(args.current)[features]
        result = compare_drift(reference, current, features)
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        result.to_csv(output, index=False)
        print(result.to_string(index=False))
        return

    if args.command == "plot":
        from fraudlens.plotting import create_evaluation_plots

        for path in create_evaluation_plots(args.bundle, args.output_dir):
            print(f"Plot written to {path}")
        return

    if args.command == "simulate":
        bundle = load_bundle(args.bundle)
        run_simulator(
            bundle,
            api_url=args.api_url,
            count=args.count,
            interval=args.interval,
            anomaly_rate=args.anomaly_rate,
            seed=args.seed,
        )
        return

    if args.command == "serve":
        try:
            from fraudlens.web.app import create_app
        except ImportError as exc:
            raise SystemExit("Install web dependencies using pip install -e '.[web]'.") from exc
        app = create_app()
        app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()
