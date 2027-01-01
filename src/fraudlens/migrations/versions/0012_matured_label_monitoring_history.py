"""Persist matured-label monitoring runs, alert incidents and delivery history."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy import text

revision = "0012_matured_label_monitoring_history"
down_revision = "0011_bootstrap_rollback_guards"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "model_monitoring_runs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("environment", sa.String(length=20), nullable=False),
        sa.Column(
            "champion_model_version_id",
            sa.String(length=64),
            sa.ForeignKey("model_versions.model_version"),
            nullable=True,
        ),
        sa.Column("status", sa.String(length=40), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("report", sa.JSON(), nullable=False),
        sa.Column("report_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "created_by_user_id",
            sa.Integer(),
            sa.ForeignKey("users.id"),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_monitoring_runs_tenant_environment_time",
        "model_monitoring_runs",
        ["tenant_id", "environment", "evaluated_at"],
    )
    op.create_index("ix_model_monitoring_runs_tenant_id", "model_monitoring_runs", ["tenant_id"])
    op.create_index("ix_model_monitoring_runs_environment", "model_monitoring_runs", ["environment"])
    op.create_index(
        "ix_model_monitoring_runs_champion_model_version_id",
        "model_monitoring_runs",
        ["champion_model_version_id"],
    )
    op.create_index("ix_model_monitoring_runs_status", "model_monitoring_runs", ["status"])
    op.create_index(
        "ix_model_monitoring_runs_evaluated_at",
        "model_monitoring_runs",
        ["evaluated_at"],
    )
    op.create_index(
        "ix_model_monitoring_runs_created_at",
        "model_monitoring_runs",
        ["created_at"],
    )

    op.create_table(
        "model_monitoring_alerts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("environment", sa.String(length=20), nullable=False),
        sa.Column(
            "champion_model_version_id",
            sa.String(length=64),
            sa.ForeignKey("model_versions.model_version"),
            nullable=False,
        ),
        sa.Column("alert_code", sa.String(length=80), nullable=False),
        sa.Column("severity", sa.String(length=12), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="OPEN"),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("occurrence_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "latest_run_id",
            sa.String(length=36),
            sa.ForeignKey("model_monitoring_runs.id"),
            nullable=False,
        ),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("acknowledged_by_user_id", sa.Integer(), sa.ForeignKey("users.id")),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True)),
        sa.Column("acknowledgement_rationale", sa.String(length=500)),
        sa.Column("resolved_by_user_id", sa.Integer(), sa.ForeignKey("users.id")),
        sa.Column("resolved_at", sa.DateTime(timezone=True)),
        sa.Column("resolution_rationale", sa.String(length=500)),
    )
    op.create_index(
        "uq_monitoring_alert_active_incident",
        "model_monitoring_alerts",
        ["tenant_id", "environment", "champion_model_version_id", "alert_code"],
        unique=True,
        sqlite_where=text("status IN ('OPEN', 'ACKNOWLEDGED')"),
        postgresql_where=text("status IN ('OPEN', 'ACKNOWLEDGED')"),
    )
    op.create_index(
        "ix_monitoring_alert_tenant_status",
        "model_monitoring_alerts",
        ["tenant_id", "status", "last_seen_at"],
    )
    op.create_index("ix_model_monitoring_alerts_tenant_id", "model_monitoring_alerts", ["tenant_id"])
    op.create_index("ix_model_monitoring_alerts_environment", "model_monitoring_alerts", ["environment"])
    op.create_index(
        "ix_model_monitoring_alerts_champion_model_version_id",
        "model_monitoring_alerts",
        ["champion_model_version_id"],
    )
    op.create_index("ix_model_monitoring_alerts_status", "model_monitoring_alerts", ["status"])
    op.create_index(
        "ix_model_monitoring_alerts_latest_run_id",
        "model_monitoring_alerts",
        ["latest_run_id"],
    )

    op.create_table(
        "model_monitoring_alert_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column(
            "alert_id",
            sa.Integer(),
            sa.ForeignKey("model_monitoring_alerts.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "run_id",
            sa.String(length=36),
            sa.ForeignKey("model_monitoring_runs.id"),
            nullable=True,
        ),
        sa.Column("action", sa.String(length=20), nullable=False),
        sa.Column("actor_user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("rationale", sa.String(length=500), nullable=False, server_default=""),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_monitoring_alert_events_tenant_alert",
        "model_monitoring_alert_events",
        ["tenant_id", "alert_id", "created_at"],
    )
    op.create_index("ix_model_monitoring_alert_events_tenant_id", "model_monitoring_alert_events", ["tenant_id"])
    op.create_index("ix_model_monitoring_alert_events_alert_id", "model_monitoring_alert_events", ["alert_id"])
    op.create_index("ix_model_monitoring_alert_events_run_id", "model_monitoring_alert_events", ["run_id"])
    op.create_index("ix_model_monitoring_alert_events_action", "model_monitoring_alert_events", ["action"])
    op.create_index(
        "ix_model_monitoring_alert_events_actor_user_id",
        "model_monitoring_alert_events",
        ["actor_user_id"],
    )
    op.create_index(
        "ix_model_monitoring_alert_events_created_at",
        "model_monitoring_alert_events",
        ["created_at"],
    )

    op.create_table(
        "model_monitoring_notifications",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column(
            "alert_id",
            sa.Integer(),
            sa.ForeignKey("model_monitoring_alerts.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("run_id", sa.String(length=36), sa.ForeignKey("model_monitoring_runs.id"), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=12), nullable=False, server_default="PENDING"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease_until", sa.DateTime(timezone=True)),
        sa.Column("lease_token", sa.String(length=36)),
        sa.Column("last_error", sa.String(length=80)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("alert_id", "run_id", name="uq_monitoring_notification_alert_run"),
    )
    op.create_index(
        "ix_monitoring_notifications_due",
        "model_monitoring_notifications",
        ["tenant_id", "status", "available_at"],
    )
    op.create_index(
        "ix_model_monitoring_notifications_tenant_id",
        "model_monitoring_notifications",
        ["tenant_id"],
    )
    op.create_index(
        "ix_model_monitoring_notifications_alert_id",
        "model_monitoring_notifications",
        ["alert_id"],
    )
    op.create_index(
        "ix_model_monitoring_notifications_run_id",
        "model_monitoring_notifications",
        ["run_id"],
    )
    op.create_index(
        "ix_model_monitoring_notifications_status",
        "model_monitoring_notifications",
        ["status"],
    )
    op.create_index(
        "ix_model_monitoring_notifications_available_at",
        "model_monitoring_notifications",
        ["available_at"],
    )
    op.create_index(
        "ix_model_monitoring_notifications_created_at",
        "model_monitoring_notifications",
        ["created_at"],
    )

    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        connection.execute(text("""
            CREATE OR REPLACE FUNCTION fraudlens_guard_monitoring_alert_event()
            RETURNS trigger LANGUAGE plpgsql AS $fn$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM model_monitoring_alerts a
                    WHERE a.id = NEW.alert_id AND a.tenant_id = NEW.tenant_id
                ) THEN
                    RAISE EXCEPTION 'monitoring alert event tenant does not match its incident';
                END IF;
                IF NEW.run_id IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM model_monitoring_runs r
                    WHERE r.id = NEW.run_id AND r.tenant_id = NEW.tenant_id
                ) THEN
                    RAISE EXCEPTION 'monitoring alert event run tenant does not match';
                END IF;
                IF NEW.action IN ('OPENED', 'REPEATED') AND NOT EXISTS (
                    SELECT 1
                    FROM model_monitoring_alerts a
                    JOIN model_monitoring_runs r ON r.id = NEW.run_id
                    WHERE a.id = NEW.alert_id
                      AND a.tenant_id = NEW.tenant_id
                                            AND r.tenant_id = NEW.tenant_id
                      AND r.environment = a.environment
                      AND r.champion_model_version_id = a.champion_model_version_id
                ) THEN
                    RAISE EXCEPTION 'monitoring lifecycle event must reference the incident latest same-tenant run';
                END IF;
                IF NEW.action IN ('ACKNOWLEDGED', 'RESOLVED') THEN
                    IF NEW.actor_user_id IS NULL OR NEW.run_id IS NOT NULL
                       OR NEW.rationale IS NULL OR length(btrim(NEW.rationale)) < 20
                       OR NOT EXISTS (
                           SELECT 1 FROM users u
                           WHERE u.id = NEW.actor_user_id
                             AND u.role IN ('platform_ml_engineer', 'platform_security_admin')
                       ) THEN
                        RAISE EXCEPTION 'monitoring alert acknowledgement or resolution requires a platform operator and rationale';
                    END IF;
                ELSIF NEW.action IN ('OPENED', 'REPEATED') THEN
                    IF NEW.actor_user_id IS NOT NULL OR NEW.run_id IS NULL THEN
                        RAISE EXCEPTION 'system monitoring events require a run and no user actor';
                    END IF;
                ELSE
                    RAISE EXCEPTION 'unsupported monitoring alert lifecycle action';
                END IF;
                RETURN NEW;
            END; $fn$;
            CREATE TRIGGER model_monitoring_alert_events_insert_guard
            BEFORE INSERT ON model_monitoring_alert_events
            FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_monitoring_alert_event();

            CREATE OR REPLACE FUNCTION fraudlens_guard_monitoring_alert_insert()
            RETURNS trigger LANGUAGE plpgsql AS $fn$
            BEGIN
                IF NEW.status IS DISTINCT FROM 'OPEN'
                   OR NEW.occurrence_count <> 1
                   OR NEW.acknowledged_by_user_id IS NOT NULL
                   OR NEW.acknowledged_at IS NOT NULL
                   OR NEW.acknowledgement_rationale IS NOT NULL
                   OR NEW.resolved_by_user_id IS NOT NULL
                   OR NEW.resolved_at IS NOT NULL
                   OR NEW.resolution_rationale IS NOT NULL
                   OR NOT EXISTS (
                       SELECT 1 FROM model_monitoring_runs r
                       WHERE r.id = NEW.latest_run_id
                         AND r.tenant_id = NEW.tenant_id
                         AND r.environment = NEW.environment
                         AND r.champion_model_version_id = NEW.champion_model_version_id
                   ) THEN
                    RAISE EXCEPTION 'monitoring alert must start open and reference a same-tenant same-champion run';
                END IF;
                RETURN NEW;
            END; $fn$;
            CREATE TRIGGER model_monitoring_alert_insert_guard
            BEFORE INSERT ON model_monitoring_alerts
            FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_monitoring_alert_insert();

            CREATE OR REPLACE FUNCTION fraudlens_guard_monitoring_alert_update()
            RETURNS trigger LANGUAGE plpgsql AS $fn$
            BEGIN
                IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                   OR NEW.environment IS DISTINCT FROM OLD.environment
                   OR NEW.champion_model_version_id IS DISTINCT FROM OLD.champion_model_version_id
                   OR NEW.alert_code IS DISTINCT FROM OLD.alert_code
                   OR NEW.severity IS DISTINCT FROM OLD.severity
                   OR NEW.first_seen_at IS DISTINCT FROM OLD.first_seen_at
                   OR NEW.occurrence_count < OLD.occurrence_count
                   OR NEW.last_seen_at < OLD.last_seen_at
                   OR NOT EXISTS (
                       SELECT 1 FROM model_monitoring_runs r
                       WHERE r.id = NEW.latest_run_id
                         AND r.tenant_id = NEW.tenant_id
                         AND r.environment = NEW.environment
                         AND r.champion_model_version_id = NEW.champion_model_version_id
                   ) THEN
                    RAISE EXCEPTION 'monitoring alert identity and counters are protected';
                END IF;
                IF (
                    NEW.latest_run_id IS DISTINCT FROM OLD.latest_run_id
                    OR NEW.details::text IS DISTINCT FROM OLD.details::text
                    OR NEW.occurrence_count <> OLD.occurrence_count
                    OR NEW.last_seen_at IS DISTINCT FROM OLD.last_seen_at
                ) AND (
                    NEW.latest_run_id IS NOT DISTINCT FROM OLD.latest_run_id
                    OR NEW.occurrence_count <> OLD.occurrence_count + 1
                    OR NOT EXISTS (
                        SELECT 1 FROM model_monitoring_alert_events e
                        WHERE e.alert_id = OLD.id
                          AND e.tenant_id = OLD.tenant_id
                          AND e.action = 'REPEATED'
                          AND e.run_id = NEW.latest_run_id
                          AND e.actor_user_id IS NULL
                    )
                ) THEN
                    RAISE EXCEPTION 'monitoring incident recurrence requires matching immutable REPEATED evidence';
                END IF;
                IF NEW.status IS DISTINCT FROM OLD.status THEN
                    IF OLD.status = 'OPEN' AND NEW.status = 'ACKNOWLEDGED' THEN
                        IF NEW.acknowledged_by_user_id IS NULL
                           OR NEW.acknowledged_at IS NULL
                           OR NEW.acknowledgement_rationale IS NULL
                           OR NOT EXISTS (
                               SELECT 1 FROM model_monitoring_alert_events e
                               WHERE e.alert_id = OLD.id AND e.tenant_id = OLD.tenant_id
                                 AND e.action = 'ACKNOWLEDGED'
                                 AND e.actor_user_id = NEW.acknowledged_by_user_id
                                 AND e.rationale = NEW.acknowledgement_rationale
                           ) THEN
                            RAISE EXCEPTION 'alert acknowledgement requires matching immutable operator evidence';
                        END IF;
                    ELSIF OLD.status = 'ACKNOWLEDGED' AND NEW.status = 'RESOLVED' THEN
                        IF NEW.resolved_by_user_id IS NULL
                           OR NEW.resolved_at IS NULL
                           OR NEW.resolution_rationale IS NULL
                           OR NOT EXISTS (
                               SELECT 1 FROM model_monitoring_alert_events e
                               WHERE e.alert_id = OLD.id AND e.tenant_id = OLD.tenant_id
                                 AND e.action = 'RESOLVED'
                                 AND e.actor_user_id = NEW.resolved_by_user_id
                                 AND e.rationale = NEW.resolution_rationale
                           ) THEN
                            RAISE EXCEPTION 'alert resolution requires matching immutable operator evidence';
                        END IF;
                    ELSE
                        RAISE EXCEPTION 'invalid monitoring alert state transition';
                    END IF;
                ELSE
                    IF NEW.acknowledged_by_user_id IS DISTINCT FROM OLD.acknowledged_by_user_id
                       OR NEW.acknowledged_at IS DISTINCT FROM OLD.acknowledged_at
                       OR NEW.acknowledgement_rationale IS DISTINCT FROM OLD.acknowledgement_rationale
                       OR NEW.resolved_by_user_id IS DISTINCT FROM OLD.resolved_by_user_id
                       OR NEW.resolved_at IS DISTINCT FROM OLD.resolved_at
                       OR NEW.resolution_rationale IS DISTINCT FROM OLD.resolution_rationale THEN
                        RAISE EXCEPTION 'monitoring acknowledgement and resolution evidence is immutable';
                    END IF;
                END IF;
                IF NEW.status NOT IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED') THEN
                    RAISE EXCEPTION 'unsupported monitoring alert status';
                END IF;
                RETURN NEW;
            END; $fn$;
            CREATE TRIGGER model_monitoring_alert_update_guard
            BEFORE UPDATE ON model_monitoring_alerts
            FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_monitoring_alert_update();

            CREATE OR REPLACE FUNCTION fraudlens_guard_monitoring_notification_insert()
            RETURNS trigger LANGUAGE plpgsql AS $fn$
            BEGIN
                IF NEW.status IS DISTINCT FROM 'PENDING'
                   OR NEW.attempts <> 0
                   OR NEW.lease_until IS NOT NULL
                   OR NEW.lease_token IS NOT NULL
                   OR NEW.sent_at IS NOT NULL
                   OR NEW.last_error IS NOT NULL
                   OR NOT EXISTS (
                       SELECT 1
                       FROM model_monitoring_alerts a
                       JOIN model_monitoring_runs r ON r.id = NEW.run_id
                       WHERE a.id = NEW.alert_id
                         AND a.tenant_id = NEW.tenant_id
                         AND a.latest_run_id = NEW.run_id
                         AND r.tenant_id = NEW.tenant_id
                         AND r.environment = a.environment
                         AND r.champion_model_version_id = a.champion_model_version_id
                   ) THEN
                    RAISE EXCEPTION 'monitoring notification must reference a same-tenant current alert and run and start pending';
                END IF;
                RETURN NEW;
            END; $fn$;
            CREATE TRIGGER model_monitoring_notification_insert_guard
            BEFORE INSERT ON model_monitoring_notifications
            FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_monitoring_notification_insert();

            CREATE OR REPLACE FUNCTION fraudlens_guard_monitoring_notification()
            RETURNS trigger LANGUAGE plpgsql AS $fn$
            BEGIN
                IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                   OR NEW.alert_id IS DISTINCT FROM OLD.alert_id
                   OR NEW.run_id IS DISTINCT FROM OLD.run_id
                   OR NEW.payload::text IS DISTINCT FROM OLD.payload::text
                   OR NEW.created_at IS DISTINCT FROM OLD.created_at
                   OR NEW.attempts < OLD.attempts
                   OR NEW.status NOT IN ('PENDING', 'PROCESSING', 'SENT', 'DEAD')
                   OR (OLD.status = 'PENDING' AND NEW.status NOT IN ('PENDING', 'PROCESSING'))
                   OR (OLD.status = 'PROCESSING' AND NEW.status NOT IN ('PROCESSING', 'PENDING', 'SENT', 'DEAD'))
                   OR (OLD.status IN ('SENT', 'DEAD') AND NEW.status IS DISTINCT FROM OLD.status) THEN
                    RAISE EXCEPTION 'monitoring notification identity is immutable';
                END IF;
                RETURN NEW;
            END; $fn$;
            CREATE TRIGGER model_monitoring_notification_identity_guard
            BEFORE UPDATE ON model_monitoring_notifications
            FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_monitoring_notification();

            CREATE OR REPLACE FUNCTION fraudlens_monitoring_immutable_rows()
            RETURNS trigger LANGUAGE plpgsql AS $fn$
            BEGIN
                RAISE EXCEPTION 'monitoring run and alert event history are append-only';
            END; $fn$;
            CREATE TRIGGER model_monitoring_runs_immutable
            BEFORE UPDATE OR DELETE ON model_monitoring_runs
            FOR EACH ROW EXECUTE FUNCTION fraudlens_monitoring_immutable_rows();
            CREATE TRIGGER model_monitoring_alert_events_immutable
            BEFORE UPDATE OR DELETE ON model_monitoring_alert_events
            FOR EACH ROW EXECUTE FUNCTION fraudlens_monitoring_immutable_rows();
            CREATE TRIGGER model_monitoring_notifications_no_delete
            BEFORE DELETE ON model_monitoring_notifications
            FOR EACH ROW EXECUTE FUNCTION fraudlens_monitoring_immutable_rows();
        """))
        tenant_predicate = "tenant_id = NULLIF(current_setting('fraudlens.tenant_id', true), '')::integer"
        monitoring_tables = (
            "model_monitoring_runs",
            "model_monitoring_alerts",
            "model_monitoring_alert_events",
            "model_monitoring_notifications",
        )
        for table in monitoring_tables:
            connection.execute(text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
            connection.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
            connection.execute(text(f"DROP POLICY IF EXISTS fraudlens_tenant_scope ON {table}"))
            connection.execute(
                text(
                    f"CREATE POLICY fraudlens_tenant_scope ON {table} "
                    f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
                )
            )
    elif connection.dialect.name == "sqlite":
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_runs_no_update
            BEFORE UPDATE ON model_monitoring_runs
            BEGIN SELECT RAISE(ABORT, 'model_monitoring_runs are immutable snapshots'); END
        """))
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_runs_no_delete
            BEFORE DELETE ON model_monitoring_runs
            BEGIN SELECT RAISE(ABORT, 'model_monitoring_runs are immutable snapshots'); END
        """))
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_alert_events_insert_guard
            BEFORE INSERT ON model_monitoring_alert_events
            WHEN NOT EXISTS (
                SELECT 1 FROM model_monitoring_alerts a
                WHERE a.id = NEW.alert_id AND a.tenant_id = NEW.tenant_id
            )
             OR (NEW.run_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM model_monitoring_runs r
                WHERE r.id = NEW.run_id AND r.tenant_id = NEW.tenant_id
             ))
             OR (NEW.action IN ('ACKNOWLEDGED', 'RESOLVED') AND (
                NEW.actor_user_id IS NULL OR NEW.run_id IS NOT NULL
                OR NEW.rationale IS NULL OR length(trim(NEW.rationale)) < 20
                OR NOT EXISTS (
                    SELECT 1 FROM users u WHERE u.id = NEW.actor_user_id
                    AND u.role IN ('platform_ml_engineer', 'platform_security_admin')
                )
             ))
             OR (NEW.action IN ('OPENED', 'REPEATED') AND (
                NEW.actor_user_id IS NOT NULL OR NEW.run_id IS NULL
             ))
             OR (NEW.action IN ('OPENED', 'REPEATED') AND NOT EXISTS (
                SELECT 1 FROM model_monitoring_alerts a
                JOIN model_monitoring_runs r ON r.id = NEW.run_id
                WHERE a.id = NEW.alert_id AND a.tenant_id = NEW.tenant_id
                  AND a.latest_run_id = NEW.run_id
                  AND r.tenant_id = NEW.tenant_id
                  AND r.environment = a.environment
                  AND r.champion_model_version_id IS a.champion_model_version_id
             ))
             OR NEW.action NOT IN ('OPENED', 'REPEATED', 'ACKNOWLEDGED', 'RESOLVED')
            BEGIN SELECT RAISE(ABORT, 'monitoring alert event has invalid tenant, actor or lifecycle evidence'); END
        """))
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_alert_events_no_update
            BEFORE UPDATE ON model_monitoring_alert_events
            BEGIN SELECT RAISE(ABORT, 'model_monitoring_alert_events are append-only'); END
        """))
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_alert_events_no_delete
            BEFORE DELETE ON model_monitoring_alert_events
            BEGIN SELECT RAISE(ABORT, 'model_monitoring_alert_events are append-only'); END
        """))
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_alert_insert_guard
            BEFORE INSERT ON model_monitoring_alerts
            WHEN NEW.status IS NOT 'OPEN'
             OR NEW.occurrence_count != 1
             OR NEW.acknowledged_by_user_id IS NOT NULL
             OR NEW.acknowledged_at IS NOT NULL
             OR NEW.acknowledgement_rationale IS NOT NULL
             OR NEW.resolved_by_user_id IS NOT NULL
             OR NEW.resolved_at IS NOT NULL
             OR NEW.resolution_rationale IS NOT NULL
             OR NOT EXISTS (
                SELECT 1 FROM model_monitoring_runs r
                WHERE r.id = NEW.latest_run_id
                  AND r.tenant_id = NEW.tenant_id
                  AND r.environment = NEW.environment
                  AND r.champion_model_version_id IS NEW.champion_model_version_id
             )
            BEGIN SELECT RAISE(ABORT, 'monitoring alert must start open and reference a same-tenant same-champion run'); END
        """))
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_alert_update_guard
            BEFORE UPDATE ON model_monitoring_alerts
            WHEN NEW.id IS NOT OLD.id
             OR NEW.tenant_id IS NOT OLD.tenant_id
             OR NEW.environment IS NOT OLD.environment
             OR NEW.champion_model_version_id IS NOT OLD.champion_model_version_id
             OR NEW.alert_code IS NOT OLD.alert_code
             OR NEW.severity IS NOT OLD.severity
             OR NEW.first_seen_at IS NOT OLD.first_seen_at
             OR NEW.occurrence_count < OLD.occurrence_count
             OR NEW.last_seen_at < OLD.last_seen_at
             OR (
                (
                    NEW.latest_run_id IS NOT OLD.latest_run_id
                    OR NEW.details IS NOT OLD.details
                    OR NEW.occurrence_count != OLD.occurrence_count
                    OR NEW.last_seen_at IS NOT OLD.last_seen_at
                )
                AND (
                    NEW.latest_run_id IS OLD.latest_run_id
                    OR NEW.occurrence_count != OLD.occurrence_count + 1
                    OR NOT EXISTS (
                        SELECT 1 FROM model_monitoring_alert_events e
                        WHERE e.alert_id = OLD.id
                          AND e.tenant_id = OLD.tenant_id
                          AND e.action = 'REPEATED'
                          AND e.run_id = NEW.latest_run_id
                          AND e.actor_user_id IS NULL
                    )
                )
             )
             OR (
                NEW.status IS NOT OLD.status
                AND NOT (
                    OLD.status = 'OPEN' AND NEW.status = 'ACKNOWLEDGED'
                    AND NEW.acknowledged_by_user_id IS NOT NULL
                    AND NEW.acknowledged_at IS NOT NULL
                    AND NEW.acknowledgement_rationale IS NOT NULL
                    AND EXISTS (
                        SELECT 1 FROM model_monitoring_alert_events e
                        WHERE e.alert_id = OLD.id AND e.tenant_id = OLD.tenant_id
                          AND e.action = 'ACKNOWLEDGED'
                          AND e.actor_user_id = NEW.acknowledged_by_user_id
                          AND e.rationale = NEW.acknowledgement_rationale
                    )
                )
                AND NOT (
                    OLD.status = 'ACKNOWLEDGED' AND NEW.status = 'RESOLVED'
                    AND NEW.resolved_by_user_id IS NOT NULL
                    AND NEW.resolved_at IS NOT NULL
                    AND NEW.resolution_rationale IS NOT NULL
                    AND EXISTS (
                        SELECT 1 FROM model_monitoring_alert_events e
                        WHERE e.alert_id = OLD.id AND e.tenant_id = OLD.tenant_id
                          AND e.action = 'RESOLVED'
                          AND e.actor_user_id = NEW.resolved_by_user_id
                          AND e.rationale = NEW.resolution_rationale
                    )
                )
             )
             OR (
                NEW.status IS OLD.status
                AND (
                    NEW.acknowledged_by_user_id IS NOT OLD.acknowledged_by_user_id
                    OR NEW.acknowledged_at IS NOT OLD.acknowledged_at
                    OR NEW.acknowledgement_rationale IS NOT OLD.acknowledgement_rationale
                    OR NEW.resolved_by_user_id IS NOT OLD.resolved_by_user_id
                    OR NEW.resolved_at IS NOT OLD.resolved_at
                    OR NEW.resolution_rationale IS NOT OLD.resolution_rationale
                )
             )
             OR NEW.status NOT IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED')
             OR NOT EXISTS (
                SELECT 1 FROM model_monitoring_runs r
                WHERE r.id = NEW.latest_run_id
                  AND r.tenant_id = NEW.tenant_id
                  AND r.environment = NEW.environment
                  AND r.champion_model_version_id IS NEW.champion_model_version_id
             )
            BEGIN SELECT RAISE(ABORT, 'monitoring alert changes require an audited lifecycle transition'); END
        """))
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_notifications_insert_guard
            BEFORE INSERT ON model_monitoring_notifications
            WHEN NEW.status IS NOT 'PENDING'
             OR NEW.attempts != 0
             OR NEW.lease_until IS NOT NULL
             OR NEW.lease_token IS NOT NULL
             OR NEW.sent_at IS NOT NULL
             OR NEW.last_error IS NOT NULL
             OR NOT EXISTS (
                SELECT 1
                FROM model_monitoring_alerts a
                JOIN model_monitoring_runs r ON r.id = NEW.run_id
                WHERE a.id = NEW.alert_id
                  AND a.tenant_id = NEW.tenant_id
                  AND a.latest_run_id = NEW.run_id
                  AND r.tenant_id = NEW.tenant_id
                  AND r.environment = a.environment
                  AND r.champion_model_version_id IS a.champion_model_version_id
             )
            BEGIN SELECT RAISE(ABORT, 'monitoring notification must reference a same-tenant current alert and run and start pending'); END
        """))
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_notifications_identity_guard
            BEFORE UPDATE ON model_monitoring_notifications
            WHEN NEW.id IS NOT OLD.id OR NEW.tenant_id IS NOT OLD.tenant_id
             OR NEW.alert_id IS NOT OLD.alert_id OR NEW.run_id IS NOT OLD.run_id
             OR NEW.payload IS NOT OLD.payload OR NEW.created_at IS NOT OLD.created_at
             OR NEW.attempts < OLD.attempts
             OR NEW.status NOT IN ('PENDING', 'PROCESSING', 'SENT', 'DEAD')
             OR (OLD.status = 'PENDING' AND NEW.status NOT IN ('PENDING', 'PROCESSING'))
             OR (OLD.status = 'PROCESSING' AND NEW.status NOT IN ('PROCESSING', 'PENDING', 'SENT', 'DEAD'))
             OR (OLD.status IN ('SENT', 'DEAD') AND NEW.status IS NOT OLD.status)
            BEGIN SELECT RAISE(ABORT, 'monitoring notification identity or delivery state is invalid'); END
        """))
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_monitoring_notifications_no_delete
            BEFORE DELETE ON model_monitoring_notifications
            BEGIN SELECT RAISE(ABORT, 'monitoring notification delivery history cannot be deleted'); END
        """))
    else:
        raise RuntimeError(f"Unsupported migration dialect: {connection.dialect.name}")


def downgrade() -> None:
    raise RuntimeError(
        "Monitoring run and alert lifecycle history is operational model-risk evidence. "
        "Use a forward migration or a verified restore rather than deleting it."
    )
