"""Adopt the current schema and install tenant RLS under a migration identity.

This bootstrap revision supports both new databases and databases created by the
pre-Alembic startup schema code. Future schema changes must use new immutable
revisions and must not edit this file after it has been applied anywhere.
"""
from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace

from alembic import op
from sqlalchemy import ForeignKeyConstraint, MetaData, UniqueConstraint, inspect, text

revision = "0001_fraudlens_bootstrap"
down_revision = None
branch_labels = None
depends_on = None


def _add_legacy_columns(connection) -> None:
    additions = {
        "users": {"tenant_id": "INTEGER REFERENCES tenants(id)"},
        "cases": {"tenant_id": "INTEGER REFERENCES tenants(id)"},
        "transaction_events": {
            "tenant_id": "INTEGER REFERENCES tenants(id)",
            "producer_id": "VARCHAR(24)",
            "event_time": (
                "TIMESTAMP WITH TIME ZONE"
                if connection.dialect.name == "postgresql"
                else "DATETIME"
            ),
            "schema_version": "VARCHAR(32)",
        },
    }
    inspector = inspect(connection)
    for table, columns in additions.items():
        existing = {column["name"] for column in inspector.get_columns(table)}
        for name, ddl in columns.items():
            if name not in existing:
                connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))

    for statement in (
        "CREATE INDEX IF NOT EXISTS ix_users_tenant_id ON users (tenant_id)",
        "CREATE INDEX IF NOT EXISTS ix_cases_tenant_id ON cases (tenant_id)",
        "CREATE INDEX IF NOT EXISTS ix_transaction_events_tenant_id ON transaction_events (tenant_id)",
        "CREATE INDEX IF NOT EXISTS ix_transaction_events_producer_id ON transaction_events (producer_id)",
    ):
        connection.execute(text(statement))


def _backfill_tenant_and_event_contract(connection) -> None:
    connection.execute(
        text(
            "INSERT INTO tenants (slug, name, active, created_at) "
            "VALUES ('default', 'Default workspace', TRUE, CURRENT_TIMESTAMP) "
            "ON CONFLICT (slug) DO NOTHING"
        )
    )
    tenant_id = connection.execute(
        text("SELECT id FROM tenants WHERE slug = 'default'")
    ).scalar_one()

    tenant_backfill_statements = (
        text("UPDATE users SET tenant_id = :tenant_id WHERE tenant_id IS NULL"),
        text("UPDATE cases SET tenant_id = :tenant_id WHERE tenant_id IS NULL"),
        text("UPDATE transaction_events SET tenant_id = :tenant_id WHERE tenant_id IS NULL"),
    )
    for statement in tenant_backfill_statements:
        connection.execute(statement, {"tenant_id": tenant_id})
    connection.execute(
        text("UPDATE transaction_events SET producer_id = 'legacy' WHERE producer_id IS NULL")
    )
    connection.execute(
        text("UPDATE transaction_events SET event_time = created_at WHERE event_time IS NULL")
    )
    connection.execute(
        text(
            "UPDATE transaction_events SET schema_version = 'legacy-pca-v1' "
            "WHERE schema_version IS NULL"
        )
    )

    if connection.dialect.name == "postgresql":
        for table, column in (
            ("users", "tenant_id"),
            ("cases", "tenant_id"),
            ("transaction_events", "tenant_id"),
            ("transaction_events", "producer_id"),
            ("transaction_events", "event_time"),
            ("transaction_events", "schema_version"),
        ):
            connection.execute(
                text(f"ALTER TABLE {table} ALTER COLUMN {column} SET NOT NULL")
            )


def _seal_existing_audit_events(connection) -> None:
    """Backfill hash links before append-only triggers and RLS policies are installed."""
    connection.execute(
        text(
            "INSERT INTO audit_chain_head (id, event_hash) VALUES (1, :zero) "
            "ON CONFLICT (id) DO NOTHING"
        ),
        {"zero": "0" * 64},
    )
    head_hash = connection.execute(
        text("SELECT event_hash FROM audit_chain_head WHERE id = 1")
    ).scalar_one()

    sealed_ids = set(
        connection.execute(text("SELECT audit_event_id FROM audit_integrity")).scalars()
    )
    events = connection.execute(
        text(
            "SELECT id, case_id, actor, action, details, created_at "
            "FROM audit_events ORDER BY id"
        )
    ).mappings()

    from fraudlens.storage import _audit_digest

    for row in events:
        if row["id"] in sealed_ids:
            continue
        created_at = row["created_at"]
        if isinstance(created_at, str):
            created_at = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        record = SimpleNamespace(
            id=row["id"],
            case_id=row["case_id"],
            actor=row["actor"],
            action=row["action"],
            details=row["details"],
            created_at=created_at,
        )
        digest = _audit_digest(record, head_hash)
        connection.execute(
            text(
                "INSERT INTO audit_integrity (audit_event_id, previous_hash, event_hash) "
                "VALUES (:event_id, :previous_hash, :event_hash)"
            ),
            {
                "event_id": row["id"],
                "previous_hash": head_hash,
                "event_hash": digest,
            },
        )
        head_hash = digest

    connection.execute(
        text("UPDATE audit_chain_head SET event_hash = :event_hash WHERE id = 1"),
        {"event_hash": head_hash},
    )


def _install_sqlite_guards(connection) -> None:
    statements = (
        "CREATE TRIGGER IF NOT EXISTS fraudlens_audit_no_update BEFORE UPDATE ON audit_events "
        "BEGIN SELECT RAISE(ABORT, 'audit_events are append-only'); END",
        "CREATE TRIGGER IF NOT EXISTS fraudlens_audit_no_delete BEFORE DELETE ON audit_events "
        "BEGIN SELECT RAISE(ABORT, 'audit_events are append-only'); END",
        "CREATE TRIGGER IF NOT EXISTS fraudlens_integrity_no_update BEFORE UPDATE ON audit_integrity "
        "BEGIN SELECT RAISE(ABORT, 'audit_integrity is append-only'); END",
        "CREATE TRIGGER IF NOT EXISTS fraudlens_integrity_no_delete BEFORE DELETE ON audit_integrity "
        "BEGIN SELECT RAISE(ABORT, 'audit_integrity is append-only'); END",
        "CREATE TRIGGER IF NOT EXISTS fraudlens_events_no_update BEFORE UPDATE ON transaction_events "
        "BEGIN SELECT RAISE(ABORT, 'transaction_events are append-only'); END",
        "CREATE TRIGGER IF NOT EXISTS fraudlens_events_no_delete BEFORE DELETE ON transaction_events "
        "BEGIN SELECT RAISE(ABORT, 'transaction_events are append-only'); END",
    )
    for statement in statements:
        connection.execute(text(statement))


def _install_postgres_guards_and_rls(connection) -> None:
    connection.execute(
        text(
            "CREATE OR REPLACE FUNCTION fraudlens_reject_audit_mutation() RETURNS trigger "
            "LANGUAGE plpgsql AS $fn$ BEGIN "
            "RAISE EXCEPTION 'audit records are append-only'; RETURN NULL; END; $fn$"
        )
    )
    for table in ("audit_events", "audit_integrity", "transaction_events"):
        connection.execute(text(f"DROP TRIGGER IF EXISTS {table}_append_only ON {table}"))
        connection.execute(
            text(
                f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
                "FOR EACH ROW EXECUTE FUNCTION fraudlens_reject_audit_mutation()"
            )
        )

    for table in ("cases", "transaction_events"):
        connection.execute(text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
        connection.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
        connection.execute(text(f"DROP POLICY IF EXISTS fraudlens_tenant_scope ON {table}"))
        predicate = (
            "tenant_id = NULLIF(current_setting('fraudlens.tenant_id', true), '')::integer"
        )
        connection.execute(
            text(
                f"CREATE POLICY fraudlens_tenant_scope ON {table} "
                f"USING ({predicate}) WITH CHECK ({predicate})"
            )
        )

    connection.execute(text("ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY"))
    connection.execute(text("ALTER TABLE audit_events FORCE ROW LEVEL SECURITY"))
    connection.execute(text("DROP POLICY IF EXISTS fraudlens_tenant_scope ON audit_events"))
    audit_scope = (
        "EXISTS (SELECT 1 FROM cases c WHERE c.id = audit_events.case_id "
        "AND c.tenant_id = NULLIF(current_setting('fraudlens.tenant_id', true), '')::integer)"
    )
    connection.execute(
        text(
            "CREATE POLICY fraudlens_tenant_scope ON audit_events "
            f"USING ({audit_scope}) WITH CHECK ({audit_scope})"
        )
    )


def upgrade() -> None:
    connection = op.get_bind()

    # create_all is used only as a compatibility bootstrap: it creates missing
    # tables on both fresh installs and older deployments, but never alters
    # existing tables. Explicit additive changes/backfills follow below.
    from fraudlens.storage import Base

    # Freeze the baseline schema at revision 0001. Later model additions belong
    # to their own numbered revisions and must not appear ahead of alembic_version.
    baseline_metadata = MetaData()
    for source_table in Base.metadata.sorted_tables:
        if source_table.name in {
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
        }:
            continue
        table = source_table.to_metadata(baseline_metadata)
        if table.name == "users":
            oidc_columns = {"oidc_issuer", "oidc_subject"}
            for constraint in tuple(table.constraints):
                if isinstance(constraint, UniqueConstraint) and {
                    column.name for column in constraint.columns
                } & oidc_columns:
                    table.constraints.remove(constraint)
            for column_name in oidc_columns:
                if column_name in table.c:
                    table._columns.remove(table.c[column_name])
        if table.name == "transaction_events":
            source_columns = {
                "source_system",
                "source_record_id",
                "source_version",
                "source_key_id",
                "provenance_verified",
                "provenance",
                "model_version_id",
                "score_kind",
                "decision_threshold",
            }
            for constraint in tuple(table.constraints):
                if isinstance(constraint, UniqueConstraint) and {
                    column.name for column in constraint.columns
                } & source_columns:
                    table.constraints.remove(constraint)
                elif isinstance(constraint, ForeignKeyConstraint) and set(constraint.column_keys) & source_columns:
                    table.constraints.remove(constraint)
            for index in tuple(table.indexes):
                if {
                    column.name for column in index.columns
                } & source_columns:
                    table.indexes.remove(index)
            for column_name in source_columns:
                if column_name in table.c:
                    table._columns.remove(table.c[column_name])
    baseline_metadata.create_all(bind=connection, checkfirst=True)
    _add_legacy_columns(connection)
    _backfill_tenant_and_event_contract(connection)
    _seal_existing_audit_events(connection)

    if connection.dialect.name == "postgresql":
        _install_postgres_guards_and_rls(connection)
    elif connection.dialect.name == "sqlite":
        _install_sqlite_guards(connection)
    else:
        raise RuntimeError(f"Unsupported migration dialect: {connection.dialect.name}")


def downgrade() -> None:
    raise RuntimeError(
        "The bootstrap migration adopts pre-existing data and is intentionally irreversible. "
        "Restore from a verified backup instead of attempting a destructive downgrade."
    )
