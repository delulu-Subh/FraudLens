"""Command-line interface for FraudLens."""

from __future__ import annotations

import argparse
import json
import math
from getpass import getpass
from pathlib import Path

from fraudlens.config import Settings, ensure_project_dirs
from fraudlens.data.loader import read_transactions
from fraudlens.demo_data import write_demo_transactions
from fraudlens.drift import compare_drift
from fraudlens.models.backtest import run_walk_forward_backtest
from fraudlens.models.train import train_and_evaluate
from fraudlens.robustness import run_robustness_audit
from fraudlens.scoring import load_bundle, score_dataframe
from fraudlens.simulator import run_simulator


def parse_cost_sensitivity_ratios(value: str) -> list[float]:
    """Parse a comma-separated list of positive false-negative/false-positive cost ratios."""
    raw_items = [item.strip() for item in value.split(",")]
    if not raw_items or any(not item for item in raw_items):
        raise argparse.ArgumentTypeError("Supply a comma-separated list of cost ratios without empty entries.")
    try:
        ratios = [float(item) for item in raw_items]
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Cost sensitivity ratios must be numeric.") from exc
    if not ratios or any(not math.isfinite(item) or item <= 0 for item in ratios):
        raise argparse.ArgumentTypeError("Supply one or more positive finite cost ratios.")
    if len(set(ratios)) != len(ratios):
        raise argparse.ArgumentTypeError("Cost sensitivity ratios must be unique.")
    return sorted(ratios)


def parse_noise_levels(value: str) -> tuple[float, ...]:
    """Parse comma-separated IQR noise multipliers for robustness diagnostics."""
    raw_items = [item.strip() for item in value.split(",")]
    if not raw_items or any(not item for item in raw_items):
        raise argparse.ArgumentTypeError("Supply comma-separated noise levels without empty entries.")
    try:
        levels = tuple(float(item) for item in raw_items)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Noise levels must be numeric.") from exc
    if any(not math.isfinite(level) or not 0 < level <= 1 for level in levels):
        raise argparse.ArgumentTypeError("Noise levels must be in the interval (0, 1].")
    if len(set(levels)) != len(levels):
        raise argparse.ArgumentTypeError("Noise levels must be unique.")
    return tuple(sorted(levels))


def build_issuer_smoke_report(
    provider,
    *,
    tenant_id: int,
    producer_id: str,
    transaction_id: str,
    event_time: str,
    schema_version: str,
    expected_schema_version: str,
    expected_feature_columns: list[str],
) -> dict:
    """Fetch one sandbox record and verify its signed features against the model schema.

    The provider call is read-only. Feature values are deliberately excluded from the
    returned report so the command can be used in CI/deployment diagnostics safely.
    """
    from fraudlens.feature_provider import validate_provider_result

    if not isinstance(tenant_id, int) or isinstance(tenant_id, bool) or tenant_id < 1:
        raise ValueError("Issuer smoke test requires a positive tenant ID.")
    if not all(
        isinstance(value, str) and value.strip()
        for value in (producer_id, transaction_id, event_time, schema_version, expected_schema_version)
    ):
        raise ValueError("Issuer smoke test request identifiers and schema values are required.")

    if schema_version != expected_schema_version:
        raise ValueError(
            "Requested issuer schema version does not match the model bundle feature schema version."
        )

    feature_map = getattr(provider, "feature_map", None)
    expected = list(expected_feature_columns)
    if (
        not isinstance(feature_map, dict)
        or not feature_map
        or not expected
        or len(expected) != len(set(expected))
        or set(feature_map) != set(expected)
    ):
        raise ValueError(
            "Issuer feature map does not exactly match the signed model bundle feature schema."
        )

    provider_result = provider.build_features(
        tenant_id=tenant_id,
        producer_id=producer_id,
        transaction_id=transaction_id,
        facts=None,
        event_time=event_time,
        schema_version=schema_version,
    )
    features, provenance = validate_provider_result(
        provider_result,
        expected,
        require_provenance=True,
    )
    if provenance is None:
        raise ValueError("Issuer smoke test did not return verified source provenance.")
    if provenance["source_schema_version"] != expected_schema_version:
        raise ValueError("Issuer source schema version does not match the model bundle.")

    return {
        "status": "PASS",
        "signature_verified": True,
        "source_system": provenance["source_system"],
        "source_record_id": provenance["source_record_id"],
        "source_version": provenance["source_version"],
        "signing_key_id": provenance["signing_key_id"],
        "source_event_time": provenance["source_event_time"],
        "source_schema_version": provenance["source_schema_version"],
        "feature_count": len(features),
        "feature_names": expected,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="fraudlens", description="Fraud scoring and investigation platform")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser(
        "models",
        help="List supervised model candidates and their optional dependency status",
    )

    demo = sub.add_parser("demo-data", help="Generate synthetic smoke-test data")
    demo.add_argument("--output", default="data/raw/demo_transactions.csv")
    demo.add_argument("--rows", type=int, default=12000)
    demo.add_argument("--fraud-rate", type=float, default=0.015)

    intelligence_demo = sub.add_parser("intelligence-demo-data", help="Generate a synthetic multi-account financial-flow network")
    intelligence_demo.add_argument("--output", default="data/raw/financial_flows_demo.csv")
    intelligence_demo.add_argument("--rows", type=int, default=1200)
    intelligence_demo.add_argument("--random-seed", type=int, default=42)

    investigate = sub.add_parser("investigate", help="Run graph-aware screening on an authorised transaction ledger")
    investigate.add_argument("--data", required=True)
    investigate.add_argument("--output", default="reports/financial_crime_intelligence.json")
    investigate.add_argument("--review-threshold", type=float, default=None)
    investigate.add_argument("--contamination", type=float, default=0.02)
    investigate.add_argument("--random-seed", type=int, default=42)
    investigate.add_argument("--max-rows", type=int, default=100000)

    train = sub.add_parser("train", help="Train supervised and anomaly-detection baselines")
    train.add_argument("--data", required=True)
    train.add_argument("--target-column", default=None)
    train.add_argument("--exclude-columns", default="", help="Comma-separated leakage/ID columns to exclude")
    train.add_argument("--output", default="artifacts/model_bundle.joblib")
    train.add_argument("--false-positive-cost", type=float, default=5.0)
    train.add_argument("--false-negative-cost", type=float, default=500.0)
    train.add_argument("--review-capacity", type=int, default=None)
    train.add_argument("--skip-autoencoder", action="store_true")
    train.add_argument("--feature-schema-version", default="legacy-pca-v1")
    train.add_argument("--entity-column", default=None, help="Optional entity ID column for cluster-bootstrap intervals and leakage controls; not used as a model feature")
    train.add_argument(
        "--entity-disjoint",
        action="store_true",
        help="Use purged chronological partitions with each entity assigned to exactly one partition; requires --entity-column and a time column",
    )
    train.add_argument("--random-seed", type=int, default=42, help="Seed for splitting and model training")
    train.add_argument("--bootstrap-replicates", type=int, default=200, help="Test-set bootstrap replicates; use 0 to disable")

    backtest = sub.add_parser("backtest", help="Run expanding-window chronological backtesting")
    backtest.add_argument("--data", required=True)
    backtest.add_argument("--target-column", default=None)
    backtest.add_argument("--exclude-columns", default="", help="Comma-separated leakage/ID columns to exclude")
    backtest.add_argument("--time-column", default="Time")
    backtest.add_argument("--folds", type=int, default=3)
    backtest.add_argument("--min-train-fraction", type=float, default=0.50)
    backtest.add_argument(
        "--models",
        default="logistic_regression,random_forest,extra_trees,hist_gradient_boosting",
        help="Comma-separated model names; optional: xgboost, lightgbm, catboost, balanced_random_forest",
    )
    backtest.add_argument("--include-isolation-forest", action="store_true")
    backtest.add_argument("--false-positive-cost", type=float, default=5.0)
    backtest.add_argument("--false-negative-cost", type=float, default=500.0)
    backtest.add_argument(
        "--cost-sensitivity-ratios",
        type=parse_cost_sensitivity_ratios,
        default=parse_cost_sensitivity_ratios("10,50,100,500"),
        help="Comma-separated false-negative/false-positive cost ratios for validation-only sensitivity analysis",
    )
    backtest.add_argument("--review-capacity", type=int, default=None)
    backtest.add_argument("--entity-column", default=None, help="Optional entity ID column for entity-cluster and joint time/entity test uncertainty; never used as a model feature")
    backtest.add_argument("--entity-disjoint", action="store_true", help="Purge entities that cross training, calibration, validation or test boundaries in each walk-forward fold")
    backtest.add_argument("--bootstrap-replicates", type=int, default=200, help="Time-block, entity-cluster and joint time/entity bootstrap replicates; use 0 to disable")
    backtest.add_argument("--time-block-size", type=int, default=None, help="Moving-block length in distinct timestamp groups; default uses the cube-root rule")
    backtest.add_argument("--random-seed", type=int, default=42)
    backtest.add_argument("--output", default="reports/walk_forward_backtest.json")

    robustness = sub.add_parser(
        "robustness",
        help="Run fixed-model synthetic perturbation stress evaluation on labelled holdout data",
    )
    robustness.add_argument("--data", required=True, help="Separate labelled evaluation CSV")
    robustness.add_argument("--bundle", default="artifacts/model_bundle.joblib")
    robustness.add_argument("--target-column", default=None)
    robustness.add_argument("--model", default=None)
    robustness.add_argument(
        "--noise-levels",
        type=parse_noise_levels,
        default=parse_noise_levels("0.01,0.05"),
        help="Comma-separated Gaussian-noise standard deviations in feature-IQR units",
    )
    robustness.add_argument("--max-feature-ablations", type=int, default=20)
    robustness.add_argument(
        "--evasion-budget-iqr",
        type=float,
        default=0.05,
        help="Per-feature coordinate-search budget in training-reference IQR units (0, 0.5]",
    )
    robustness.add_argument("--max-evasion-rows", type=int, default=1000)
    robustness.add_argument("--max-evasion-features", type=int, default=10)
    robustness.add_argument("--evasion-passes", type=int, default=2, choices=[1, 2, 3])
    robustness.add_argument("--random-seed", type=int, default=42)
    robustness.add_argument("--output", default="reports/robustness_report.json")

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

    monitor = sub.add_parser(
        "monitor-label-drift",
        help="Compare the active champion across matured, non-overlapping time cohorts",
    )
    monitor_scope = monitor.add_mutually_exclusive_group(required=True)
    monitor_scope.add_argument("--tenant-id", type=int, action="append", help="Tenant ID; repeat for multiple tenants")
    monitor_scope.add_argument("--all-active-tenants", action="store_true", help="Run once for every active tenant")
    monitor.add_argument("--cohort-count", type=int, default=8)
    monitor.add_argument("--cohort-days", type=int, default=7)
    monitor.add_argument("--maturation-hours", type=int, default=24)
    monitor.add_argument("--output", default="reports/matured_label_drift.json")
    monitor.add_argument("--dispatch-batch-size", type=int, default=25)

    dispatch = sub.add_parser(
        "dispatch-monitoring-notifications",
        help="Retry due matured-label monitoring webhook notifications without creating a new report",
    )
    dispatch_scope = dispatch.add_mutually_exclusive_group(required=True)
    dispatch_scope.add_argument("--tenant-id", type=int, action="append", help="Tenant ID; repeat for multiple tenants")
    dispatch_scope.add_argument("--all-active-tenants", action="store_true", help="Dispatch for every active tenant")
    dispatch.add_argument("--batch-size", type=int, default=25)

    issuer_smoke = sub.add_parser(
        "issuer-smoke-test",
        help="Read one issuer sandbox transaction and verify signed features against the model schema",
    )
    issuer_smoke.add_argument("--tenant-id", type=int, required=True)
    issuer_smoke.add_argument("--producer-id", required=True)
    issuer_smoke.add_argument("--transaction-id", required=True)
    issuer_smoke.add_argument("--event-time", required=True, help="Exact timezone-aware issuer event timestamp")
    issuer_smoke.add_argument("--schema-version", required=True)

    plot = sub.add_parser("plot", help="Create PR-curve and champion confusion-matrix plots")
    plot.add_argument("--bundle", default="artifacts/model_bundle.joblib")
    plot.add_argument("--output-dir", default="reports")

    serve = sub.add_parser("serve", help="Start the local development server")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=5000)
    serve.add_argument("--debug", action="store_true")

    simulate = sub.add_parser("simulate", help="Send synthetic events to the authenticated scoring API")
    simulate.add_argument("--bundle", default="artifacts/model_bundle.joblib")
    simulate.add_argument("--api-url", default="http://127.0.0.1:5000")
    simulate.add_argument("--count", type=int, default=100)
    simulate.add_argument("--interval", type=float, default=1.0)
    simulate.add_argument("--anomaly-rate", type=float, default=0.05)
    simulate.add_argument("--seed", type=int, default=42)

    user = sub.add_parser("create-user", help="Create a local investigator account")
    user.add_argument("--username", required=True)
    user.add_argument("--role", required=True, choices=[
        "fraud_analyst",
        "senior_investigator",
        "ml_engineer",
        "security_admin",
        "auditor",
        "platform_ml_engineer",
        "platform_security_admin",
    ])
    user.add_argument("--tenant", default="default")

    tenant = sub.add_parser("create-tenant", help="Create a workspace/tenant")
    tenant.add_argument("--slug", required=True)
    tenant.add_argument("--name", required=True)

    oidc = sub.add_parser("link-oidc-user", help="Link an existing investigator to an OIDC issuer/subject")
    oidc.add_argument("--username", required=True)
    oidc.add_argument("--issuer", required=True)
    oidc.add_argument("--subject", required=True)

    producer = sub.add_parser("create-producer", help="Issue a one-time producer credential")
    producer.add_argument("--tenant", required=True)
    producer.add_argument("--name", required=True)

    revoke = sub.add_parser("revoke-producer", help="Revoke a producer credential immediately")
    revoke.add_argument("--public-id", required=True)

    worker = sub.add_parser("outbox-worker", help="Publish transactional outbox events to Redis Streams")
    worker.add_argument("--once", action="store_true", help="Process one pass and exit")
    worker.add_argument("--poll-interval", type=float, default=1.0)
    worker.add_argument("--batch-size", type=int, default=100)
    worker.add_argument("--max-attempts", type=int, default=8)

    replay = sub.add_parser("replay-dlq", help="Replay one validated publisher or consumer dead-letter event")
    replay.add_argument(
        "--source-stream",
        required=True,
        choices=["fraudlens:events:dead", "fraudlens:events:consumer-dead"],
    )
    replay.add_argument("--message-id", required=True, help="Redis Stream ID of the DLQ entry")

    consumer = sub.add_parser("outbox-consumer", help="Consume Redis Stream events with an idempotent handler")
    consumer.add_argument("--group", default="fraudlens-workers")
    consumer.add_argument("--consumer-name", default=None, help="Unique process identity; generated if omitted")
    consumer.add_argument("--stream", default="fraudlens:events")
    consumer.add_argument("--once", action="store_true", help="Process one batch and exit")
    consumer.add_argument("--batch-size", type=int, default=100)
    consumer.add_argument("--block-ms", type=int, default=1000)
    consumer.add_argument("--claim-idle-ms", type=int, default=60000)
    consumer.add_argument("--max-delivery-attempts", type=int, default=8)

    database = sub.add_parser("db-upgrade", help="Apply versioned database migrations")
    database.add_argument("--revision", default="head", help="Alembic revision target (default: head)")

    sign = sub.add_parser("sign-model", help="Sign a trained model bundle with an offline Ed25519 key")
    sign.add_argument("--bundle", required=True)
    sign.add_argument("--private-key", required=True, help="Path to an Ed25519 PEM private key")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    settings = Settings.from_env()
    ensure_project_dirs(settings)

    if args.command == "models":
        from fraudlens.models.factory import supervised_model_catalog

        print(json.dumps({
            "models": supervised_model_catalog(),
            "note": (
                "Availability means the package is installed. It does not mean a model "
                "has been trained, validated, calibrated or approved for deployment."
            ),
        }, indent=2, sort_keys=True))
        return

    if args.command == "intelligence-demo-data":
        from fraudlens.intelligence.demo_data import generate_demo_transactions

        try:
            frame = generate_demo_transactions(rows=args.rows, random_state=args.random_seed)
        except ValueError as exc:
            raise SystemExit(str(exc)) from None
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        frame.to_csv(output, index=False)
        print(json.dumps({
            "status": "SYNTHETIC_DATA_CREATED",
            "rows": len(frame),
            "output": str(output),
            "random_seed": args.random_seed,
            "contains_seeded_patterns": ["rapid_fund_dispersal", "short_circular_flow"],
        }, sort_keys=True))
        return

    if args.command == "investigate":
        import pandas as pd

        from fraudlens.intelligence import analyze_transactions

        if args.max_rows < 1:
            raise SystemExit("--max-rows must be positive.")
        try:
            frame = pd.read_csv(args.data, nrows=args.max_rows + 1)
            if len(frame) > args.max_rows:
                raise ValueError(f"Dataset exceeds the configured limit of {args.max_rows:,} rows.")
            report = analyze_transactions(
                frame,
                review_threshold=args.review_threshold,
                contamination=args.contamination,
                random_state=args.random_seed,
                max_rows=args.max_rows,
            )
        except (OSError, ValueError, pd.errors.ParserError, pd.errors.EmptyDataError, UnicodeDecodeError) as exc:
            raise SystemExit(f"Financial-crime analysis failed: {exc}") from None
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
        print(json.dumps({
            "status": "ANALYSIS_COMPLETED",
            "output": str(output),
            "dataset_fingerprint_sha256": report["dataset_fingerprint_sha256"],
            "overview": report["overview"],
            "model_evidence": report["model_evidence"],
        }, indent=2, sort_keys=True))
        return

    if args.command == "issuer-smoke-test":
        if settings.environment == "production":
            settings.validate_production()
        expected_provider = "fraudlens.feature_provider:create_issuer_feature_provider"
        if settings.feature_provider != expected_provider:
            raise SystemExit(
                "issuer-smoke-test requires FRAUDLENS_FEATURE_PROVIDER="
                + expected_provider
            )
        try:
            from fraudlens.feature_provider import create_issuer_feature_provider

            bundle = load_bundle(
                settings.model_bundle,
                public_key_file=settings.model_public_key_file,
                require_signature=settings.environment == "production",
            )
            provider = create_issuer_feature_provider()
            report = build_issuer_smoke_report(
                provider,
                tenant_id=args.tenant_id,
                producer_id=args.producer_id,
                transaction_id=args.transaction_id,
                event_time=args.event_time,
                schema_version=args.schema_version,
                expected_schema_version=bundle.get("feature_schema_version", ""),
                expected_feature_columns=bundle["feature_columns"],
            )
        except (OSError, RuntimeError, ValueError) as exc:
            raise SystemExit(f"Issuer sandbox smoke test failed: {exc}") from None
        report["environment"] = settings.environment
        report["model_feature_schema"] = "MATCHED"
        print(json.dumps(report, indent=2, sort_keys=True))
        return

    if args.command == "db-upgrade":
        if settings.migration_database_url:
            target_database_url = settings.validate_migration_target()
        elif settings.environment == "production":
            raise SystemExit("FRAUDLENS_MIGRATION_DATABASE_URL is required in production.")
        else:
            target_database_url = settings.database_url
        from alembic import command
        from alembic.config import Config as AlembicConfig

        alembic_config = AlembicConfig()
        alembic_config.set_main_option(
            "script_location",
            str(Path(__file__).resolve().parent / "migrations"),
        )
        # ConfigParser treats '%' as interpolation syntax; preserve URL-escaped credentials.
        alembic_config.set_main_option("sqlalchemy.url", target_database_url.replace("%", "%%"))
        command.upgrade(alembic_config, args.revision)
        print(f"Database migration completed: {args.revision}")
        return

    if args.command == "monitor-label-drift":
        if settings.environment == "production":
            settings.validate_production()
        notifications_enabled = settings.validate_monitoring_notifications()
        if not 1 <= args.dispatch_batch_size <= 100:
            raise SystemExit("Notification dispatch batch size must be between 1 and 100.")

        from sqlalchemy import select

        from fraudlens.model_monitoring import (
            evaluate_matured_label_drift,
            persist_matured_label_drift_run,
        )
        from fraudlens.monitoring_notifications import deliver_due_monitoring_notifications
        from fraudlens.storage import Tenant, init_database

        sessions = init_database(settings.database_url)
        if args.all_active_tenants:
            with sessions() as session:
                tenant_ids = session.scalars(
                    select(Tenant.id).where(Tenant.active.is_(True)).order_by(Tenant.id.asc())
                ).all()
        else:
            tenant_ids = sorted(set(args.tenant_id or []))
            if not tenant_ids or any(item < 1 for item in tenant_ids):
                raise SystemExit("Supply one or more positive --tenant-id values.")
            with sessions() as session:
                known_ids = set(
                    session.scalars(
                        select(Tenant.id).where(
                            Tenant.id.in_(tenant_ids),
                            Tenant.active.is_(True),
                        )
                    ).all()
                )
            unknown_ids = sorted(set(tenant_ids) - known_ids)
            if unknown_ids:
                raise SystemExit(f"Unknown tenant IDs: {unknown_ids}")

        if not tenant_ids:
            print(json.dumps({"status": "NO_ACTIVE_TENANTS", "runs": []}, sort_keys=True))
            return

        output_base = Path(args.output)
        results = []
        for tenant_id in tenant_ids:
            report = evaluate_matured_label_drift(
                sessions,
                tenant_id=tenant_id,
                environment=settings.environment,
                cohort_count=args.cohort_count,
                cohort_days=args.cohort_days,
                maturation_hours=args.maturation_hours,
            )
            persisted = persist_matured_label_drift_run(
                sessions,
                report,
                tenant_id=tenant_id,
                environment=settings.environment,
                notifications_enabled=notifications_enabled,
            )
            delivery = deliver_due_monitoring_notifications(
                sessions,
                tenant_id=tenant_id,
                webhook_url=settings.monitoring_webhook_url,
                webhook_secret=settings.monitoring_webhook_secret,
                batch_size=args.dispatch_batch_size,
                timeout_seconds=settings.monitoring_webhook_timeout_seconds,
            )
            output = (
                output_base
                if len(tenant_ids) == 1
                else output_base.with_name(
                    f"{output_base.stem}.tenant-{tenant_id}{output_base.suffix or '.json'}"
                )
            )
            output.parent.mkdir(parents=True, exist_ok=True)
            report["run_id"] = persisted["run_id"]
            report["report_sha256"] = persisted["report_sha256"]
            report["persistence"] = persisted
            report["notification_delivery"] = delivery
            output.write_text(
                json.dumps(report, indent=2, sort_keys=True),
                encoding="utf-8",
            )
            results.append({
                "tenant_id": tenant_id,
                "status": report["status"],
                "run_id": persisted["run_id"],
                "report_sha256": persisted["report_sha256"],
                "alert_codes": [item["code"] for item in report.get("alerts", [])],
                "notifications": delivery,
                "output": str(output),
            })

        print(json.dumps({
            "environment": settings.environment,
            "notifications_enabled": notifications_enabled,
            "tenant_count": len(tenant_ids),
            "runs": results,
        }, sort_keys=True))
        return

    if args.command == "dispatch-monitoring-notifications":
        if settings.environment == "production":
            settings.validate_production()
        notifications_enabled = settings.validate_monitoring_notifications()
        if not notifications_enabled:
            raise SystemExit(
                "Monitoring notifications are disabled; configure both monitoring webhook settings."
            )
        if not 1 <= args.batch_size <= 100:
            raise SystemExit("Notification dispatch batch size must be between 1 and 100.")

        from sqlalchemy import select

        from fraudlens.monitoring_notifications import deliver_due_monitoring_notifications
        from fraudlens.storage import Tenant, init_database

        sessions = init_database(settings.database_url)
        if args.all_active_tenants:
            with sessions() as session:
                tenant_ids = session.scalars(
                    select(Tenant.id).where(Tenant.active.is_(True)).order_by(Tenant.id.asc())
                ).all()
        else:
            tenant_ids = sorted(set(args.tenant_id or []))
            if not tenant_ids or any(item < 1 for item in tenant_ids):
                raise SystemExit("Supply one or more positive --tenant-id values.")
            with sessions() as session:
                known_ids = set(
                    session.scalars(
                        select(Tenant.id).where(
                            Tenant.id.in_(tenant_ids),
                            Tenant.active.is_(True),
                        )
                    ).all()
                )
            unknown_ids = sorted(set(tenant_ids) - known_ids)
            if unknown_ids:
                raise SystemExit(f"Unknown tenant IDs: {unknown_ids}")

        results = []
        for tenant_id in tenant_ids:
            delivery = deliver_due_monitoring_notifications(
                sessions,
                tenant_id=tenant_id,
                webhook_url=settings.monitoring_webhook_url,
                webhook_secret=settings.monitoring_webhook_secret,
                batch_size=args.batch_size,
                timeout_seconds=settings.monitoring_webhook_timeout_seconds,
            )
            results.append({"tenant_id": tenant_id, **delivery})
        print(json.dumps({
            "notifications_enabled": True,
            "tenant_count": len(tenant_ids),
            "delivery": results,
        }, sort_keys=True))
        if any(item["dead"] for item in results):
            raise SystemExit("One or more monitoring notifications reached the dead-letter state.")
        return

    if args.command == "replay-dlq":
        if settings.environment == "production":
            settings.validate_production()
        if not settings.broker_configured:
            raise SystemExit(
                "Configure FRAUDLENS_BROKER_URL or the complete FRAUDLENS_BROKER_SENTINEL_* settings."
            )
        try:
            from fraudlens.broker_client import create_broker_client
            broker = create_broker_client(settings)
        except ImportError as exc:
            raise SystemExit("Install Redis support with pip install -e '.[web]'.") from exc
        from fraudlens.storage import init_database
        from fraudlens.stream_replay import replay_dead_letter


        try:
            broker.ping()
            result = replay_dead_letter(
                init_database(settings.database_url),
                broker,
                source_stream=args.source_stream,
                message_id=args.message_id,
            )
            print(json.dumps(result, sort_keys=True))
        finally:
            broker.close()
        return

    if args.command == "outbox-consumer":
        if settings.environment == "production":
            settings.validate_production()
            if not settings.event_handler:
                raise SystemExit(
                    "Production consumers require FRAUDLENS_EVENT_HANDLER=module:factory."
                )
        if not settings.broker_configured:
            raise SystemExit(
                "Configure FRAUDLENS_BROKER_URL or the complete FRAUDLENS_BROKER_SENTINEL_* settings."
            )
        if args.batch_size < 1 or args.batch_size > 1000:
            raise SystemExit("Consumer batch size must be between 1 and 1000.")
        if not 0 <= args.block_ms <= 30000 or args.claim_idle_ms < 1000:
            raise SystemExit("Consumer block/claim time settings are outside supported bounds.")
        if args.max_delivery_attempts < 1:
            raise SystemExit("Consumer max delivery attempts must be positive.")
        try:
            from fraudlens.broker_client import create_broker_client
            broker = create_broker_client(settings)
        except ImportError as exc:
            raise SystemExit("Install Redis support with pip install -e '.[web]'.") from exc
        from uuid import uuid4

        from fraudlens.storage import init_database
        from fraudlens.stream_consumer import (
            ConsoleEventHandler,
            load_event_handler,
            run_consumer,
        )

        handler = (
            load_event_handler(settings.event_handler)
            if settings.event_handler
            else ConsoleEventHandler()
        )
        consumer_name = args.consumer_name or f"consumer-{uuid4().hex[:12]}"

        try:
            # The supervised worker owns broker retries and circuit-breaker recovery.
            run_consumer(
                init_database(settings.database_url),
                broker,
                handler,
                consumer_name=consumer_name,
                group_name=args.group,
                stream_name=args.stream,
                batch_size=args.batch_size,
                block_ms=args.block_ms,
                claim_idle_ms=args.claim_idle_ms,
                max_delivery_attempts=args.max_delivery_attempts,
                once=args.once,
            )
        finally:
            broker.close()
        return

    if args.command == "outbox-worker":
        if settings.environment == "production":
            settings.validate_production()
        if not settings.broker_configured:
            raise SystemExit(
                "Configure FRAUDLENS_BROKER_URL or the complete FRAUDLENS_BROKER_SENTINEL_* settings."
            )
        if args.batch_size < 1 or args.max_attempts < 1 or args.poll_interval <= 0:
            raise SystemExit("Worker batch size, max attempts and poll interval must be positive.")
        try:
            from fraudlens.broker_client import create_broker_client
            broker = create_broker_client(settings)
        except ImportError as exc:
            raise SystemExit("Install Redis support with pip install -e '.[web]'.") from exc
        from fraudlens.outbox import run_worker
        from fraudlens.storage import init_database


        try:
            # The supervised worker owns broker retries and circuit-breaker recovery.
            run_worker(
                init_database(settings.database_url),
                broker,
                poll_interval_seconds=args.poll_interval,
                batch_size=args.batch_size,
                max_attempts=args.max_attempts,
                once=args.once,
            )
        finally:
            broker.close()
        return

    if args.command == "demo-data":
        print(f"Synthetic demo data written to {write_demo_transactions(args.output, args.rows, args.fraud_rate)}")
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
            feature_schema_version=args.feature_schema_version,
            random_state=args.random_seed,
            bootstrap_replicates=args.bootstrap_replicates,
            source_path=args.data,
            entity_column=args.entity_column,
            entity_disjoint=args.entity_disjoint,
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
            cost_sensitivity_ratios=args.cost_sensitivity_ratios,
            entity_column=args.entity_column,
            entity_disjoint=args.entity_disjoint,
            bootstrap_replicates=args.bootstrap_replicates,
            time_block_size=args.time_block_size,
        )
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2, default=list), encoding="utf-8")
        summary_path = output.with_name(f"{output.stem}_summary.csv")
        pd.DataFrame(report["model_summary"]).to_csv(summary_path, index=False)
        sensitivity_path = output.with_name(f"{output.stem}_cost_sensitivity.csv")
        sensitivity_rows = [
            {
                "false_negative_to_false_positive_ratio": scenario["false_negative_to_false_positive_ratio"],
                **model_summary,
            }
            for scenario in report["cost_sensitivity"]["scenarios"]
            for model_summary in scenario["model_summary"]
        ]
        pd.DataFrame(sensitivity_rows).to_csv(sensitivity_path, index=False)
        print(f"Walk-forward report written to {output}")
        print(f"Model summary written to {summary_path}")
        print(f"Cost-sensitivity summary written to {sensitivity_path}")
        print(pd.DataFrame(report["model_summary"]).to_string(index=False))
        return
    if args.command == "robustness":
        report = run_robustness_audit(
            read_transactions(args.data),
            load_bundle(args.bundle),
            target_column=args.target_column,
            model_name=args.model,
            random_state=args.random_seed,
            noise_levels=args.noise_levels,
            max_feature_ablations=args.max_feature_ablations,
            evasion_budget_iqr=args.evasion_budget_iqr,
            max_evasion_rows=args.max_evasion_rows,
            max_evasion_features=args.max_evasion_features,
            evasion_passes=args.evasion_passes,
        )
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2, default=list), encoding="utf-8")
        print(f"Robustness report written to {output}")
        print(
            f"Evaluated {report['evaluation_dataset']['rows']} rows using "
            f"{report['model']} at fixed threshold {report['model_threshold']:.6g}."
        )
        return
    if args.command == "score":
        result = score_dataframe(read_transactions(args.data), load_bundle(args.bundle), args.model)
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        result.to_csv(output, index=False)
        print(f"Scored {len(result)} transactions. Output: {output}")
        print(result[["rank", "model_score", "risk_percentile", "risk_tier"]].head(10).to_string(index=False))
        return
    if args.command == "drift":
        bundle = load_bundle(args.bundle)
        features = bundle["feature_columns"]
        result = compare_drift(read_transactions(args.reference)[features], read_transactions(args.current)[features], features)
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
        run_simulator(
            load_bundle(args.bundle),
            api_url=args.api_url,
            producer_token=settings.producer_token or "",
            count=args.count,
            interval=args.interval,
            anomaly_rate=args.anomaly_rate,
            seed=args.seed,
        )
        return
    if args.command == "create-user":
        from fraudlens.security import create_local_user
        from fraudlens.storage import init_database
        password = getpass("New account password (minimum 14 characters): ")
        confirmation = getpass("Confirm password: ")
        if password != confirmation:
            raise SystemExit("Passwords do not match.")
        create_local_user(
            init_database(settings.database_url),
            username=args.username,
            password=password,
            role=args.role,
            tenant_slug=args.tenant,
        )
        print(f"Created {args.role} account {args.username.strip().lower()} in tenant {args.tenant}.")
        return

    if args.command == "create-tenant":
        from fraudlens.storage import create_tenant, init_database
        tenant_id = create_tenant(
            init_database(settings.database_url),
            slug=args.slug,
            name=args.name,
        )
        print(f"Tenant {args.slug} is ready (id={tenant_id}).")
        return

    if args.command == "link-oidc-user":
        if settings.oidc_issuer and args.issuer != settings.oidc_issuer:
            raise SystemExit("The issuer must exactly match FRAUDLENS_OIDC_ISSUER.")
        from fraudlens.security import bind_oidc_identity
        from fraudlens.storage import init_database

        bind_oidc_identity(
            init_database(settings.database_url),
            username=args.username,
            issuer=args.issuer,
            subject=args.subject,
        )
        print(f"Linked OIDC identity to existing investigator {args.username.strip().lower()}.")
        return

    if args.command == "create-producer":
        from fraudlens.storage import create_producer_credential, init_database
        public_id, token = create_producer_credential(
            init_database(settings.database_url),
            tenant_slug=args.tenant,
            name=args.name,
        )
        print(f"Producer credential created. Public ID: {public_id}")
        print("Copy this token now; it will not be shown again:")
        print(token)
        return

    if args.command == "revoke-producer":
        from fraudlens.storage import init_database, revoke_producer_credential
        revoke_producer_credential(init_database(settings.database_url), args.public_id)
        print(f"Producer credential {args.public_id} revoked.")
        return
    if args.command == "sign-model":
        from fraudlens.artifact_security import sign_model_artifact
        manifest = sign_model_artifact(args.bundle, args.private_key)
        print(f"Signed model manifest written to {manifest}")
        return
    if args.command == "serve":
        if settings.environment == "production":
            raise SystemExit("The Flask development server is disabled in production. Start with Gunicorn.")
        if args.debug and settings.environment != "development":
            raise SystemExit("Debug mode is available only in development.")
        try:
            from fraudlens.web.app import create_app
        except ImportError as exc:
            raise SystemExit("Install the web dependencies with pip install -e '.[web]'.") from exc
        create_app(settings).run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()
