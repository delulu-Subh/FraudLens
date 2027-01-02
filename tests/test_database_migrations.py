from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

from fraudlens.storage import CURRENT_SCHEMA_REVISION, init_database


def test_alembic_bootstrap_creates_a_versioned_sqlite_schema(tmp_path: Path):
    database_path = tmp_path / "alembic-bootstrap.db"
    database_url = f"sqlite:///{database_path.as_posix()}"
    migration_dir = Path(__file__).resolve().parents[1] / "src" / "fraudlens" / "migrations"

    config = Config()
    config.set_main_option("script_location", str(migration_dir))
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    # Assert each revision applies only its own schema changes.
    command.upgrade(config, "0001_fraudlens_bootstrap")
    engine = create_engine(database_url)
    try:
        tables_at_0001 = set(inspect(engine).get_table_names())
        users_at_0001 = {column["name"] for column in inspect(engine).get_columns("users")}
        assert "outbox_events" not in tables_at_0001
        assert "oidc_issuer" not in users_at_0001
        assert "oidc_subject" not in users_at_0001
    finally:
        engine.dispose()

    command.upgrade(config, "0002_transactional_outbox")
    engine = create_engine(database_url)
    try:
        assert "outbox_events" in set(inspect(engine).get_table_names())
        outbox_indexes_at_0002 = {
            item["name"] for item in inspect(engine).get_indexes("outbox_events")
        }
        assert "ix_outbox_tenant_status_available" not in outbox_indexes_at_0002
        users_at_0002 = {column["name"] for column in inspect(engine).get_columns("users")}
        assert "oidc_issuer" not in users_at_0002
        assert "oidc_subject" not in users_at_0002
    finally:
        engine.dispose()

    command.upgrade(config, "0003_oidc_investigator_identity")
    engine = create_engine(database_url)
    try:
        tables_at_0003 = set(inspect(engine).get_table_names())
        assert "producer_access_tokens" not in tables_at_0003
    finally:
        engine.dispose()

    command.upgrade(config, "0004_producer_oauth")
    engine = create_engine(database_url)
    try:
        assert "producer_access_tokens" in set(inspect(engine).get_table_names())
        event_columns_at_0004 = {
            column["name"] for column in inspect(engine).get_columns("transaction_events")
        }
        assert "source_record_id" not in event_columns_at_0004
        assert "provenance" not in event_columns_at_0004
    finally:
        engine.dispose()

    command.upgrade(config, "0005_signed_source_lineage")
    engine = create_engine(database_url)
    try:
        event_columns_at_0005 = {
            column["name"] for column in inspect(engine).get_columns("transaction_events")
        }
        assert {
            "source_system",
            "source_record_id",
            "source_version",
            "source_key_id",
            "provenance_verified",
            "provenance",
        }.issubset(event_columns_at_0005)
        indexes = {item["name"] for item in inspect(engine).get_indexes("transaction_events")}
        assert "uq_transaction_source_record" in indexes
        assert "consumed_event_receipts" not in set(inspect(engine).get_table_names())
    finally:
        engine.dispose()

    command.upgrade(config, "0006_stream_consumer_receipts")
    engine = create_engine(database_url)
    try:
        assert "consumed_event_receipts" in set(inspect(engine).get_table_names())
        assert "ix_outbox_tenant_status_available" not in {
            item["name"] for item in inspect(engine).get_indexes("outbox_events")
        }
        receipt_constraints = {
            item["name"]
            for item in inspect(engine).get_unique_constraints("consumed_event_receipts")
        }
        assert "uq_consumed_event_receipt" in receipt_constraints
    finally:
        engine.dispose()

    command.upgrade(config, "0007_outbox_backpressure_index")
    engine = create_engine(database_url)
    try:
        outbox_indexes_at_0007 = {
            item["name"] for item in inspect(engine).get_indexes("outbox_events")
        }
        assert "ix_outbox_tenant_status_available" in outbox_indexes_at_0007
        outbox_index = next(
            item for item in inspect(engine).get_indexes("outbox_events")
            if item["name"] == "ix_outbox_tenant_status_available"
        )
        assert outbox_index["column_names"] == ["tenant_id", "status", "available_at"]
    finally:
        engine.dispose()

    command.upgrade(config, "0008_model_governance_registry")
    engine = create_engine(database_url)
    try:
        tables_at_0008 = set(inspect(engine).get_table_names())
        assert "model_versions" in tables_at_0008
        assert "model_shadow_predictions" not in tables_at_0008
        assert {
            "model_monitoring_runs",
            "model_monitoring_alerts",
            "model_monitoring_alert_events",
            "model_monitoring_notifications",
        }.isdisjoint(tables_at_0008)
        event_columns_at_0008 = {
            column["name"] for column in inspect(engine).get_columns("transaction_events")
        }
        assert "model_version_id" not in event_columns_at_0008
    finally:
        engine.dispose()

    command.upgrade(config, "head")
    engine = create_engine(database_url)
    try:
        tables = set(inspect(engine).get_table_names())
        user_columns = {column["name"] for column in inspect(engine).get_columns("users")}
        assert {"oidc_issuer", "oidc_subject"}.issubset(user_columns)
        event_columns = {column["name"] for column in inspect(engine).get_columns("transaction_events")}
        assert {
            "source_system",
            "source_record_id",
            "source_version",
            "source_key_id",
            "provenance_verified",
            "provenance",
            "model_version_id",
            "score_kind",
            "decision_threshold",
        }.issubset(event_columns)
        assert "uq_transaction_source_record" in {
            item["name"] for item in inspect(engine).get_indexes("transaction_events")
        }
        assert "ix_outbox_tenant_status_available" in {
            item["name"] for item in inspect(engine).get_indexes("outbox_events")
        }
        event_foreign_keys = inspect(engine).get_foreign_keys("transaction_events")
        assert any(
            item.get("referred_table") == "model_versions"
            and item.get("constrained_columns") == ["model_version_id"]
            for item in event_foreign_keys
        )
        assert {
            "alembic_version",
            "tenants",
            "producer_credentials",
            "users",
            "cases",
            "transaction_events",
            "audit_events",
            "audit_integrity",
            "audit_chain_head",
            "outbox_events",
            "producer_access_tokens",
            "consumed_event_receipts",
            "model_versions",
            "model_deployments",
            "model_governance_events",
            "model_governance_chain_head",
            "model_shadow_assignments",
            "model_shadow_predictions",
            "transaction_label_events",
            "model_monitoring_runs",
            "model_monitoring_alerts",
            "model_monitoring_alert_events",
            "model_monitoring_notifications",
            "financial_investigations",
            "financial_investigation_findings",
            "financial_investigation_events",
        }.issubset(tables)
        with engine.connect() as connection:
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert revision == CURRENT_SCHEMA_REVISION
            trigger_names = {
                row[0]
                for row in connection.execute(
                    text("SELECT name FROM sqlite_master WHERE type='trigger'")
                ).all()
            }
            assert {
                "fraudlens_governance_bootstrap_metrics_guard",
                "fraudlens_governance_rollback_insert_guard",
                "fraudlens_monitoring_runs_no_update",
                "fraudlens_monitoring_alert_events_no_update",
                "fraudlens_monitoring_alert_update_guard",
                "fraudlens_monitoring_notifications_no_delete",
                "financial_investigations_identity_guard",
                "financial_investigations_no_delete",
                "financial_investigation_findings_identity_guard",
                "financial_investigation_findings_no_delete",
                "financial_investigation_events_insert_guard",
                "financial_investigation_events_no_update",
                "financial_investigation_events_no_delete",
            }.issubset(trigger_names)
            active_alert_index = next(
                item
                for item in inspect(engine).get_indexes("model_monitoring_alerts")
                if item["name"] == "uq_monitoring_alert_active_incident"
            )
            assert bool(active_alert_index["unique"])
            assert (
                "status IN ('OPEN', 'ACKNOWLEDGED')"
                in str(active_alert_index["dialect_options"]["sqlite_where"])
            )
            tenant_slug = connection.execute(
                text("SELECT slug FROM tenants WHERE id = 1")
            ).scalar_one()
            assert tenant_slug == "default"
    finally:
        engine.dispose()

    # Application startup may use the migrated local database, but does not
    # need Alembic permissions to use it.
    sessions = init_database(database_url)
    with sessions() as session:
        assert session.execute(text("SELECT COUNT(*) FROM tenants")).scalar_one() == 1
