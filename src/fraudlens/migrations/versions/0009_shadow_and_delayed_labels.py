"""Add champion/shadow score lineage and delayed adjudicated labels."""

from __future__ import annotations

from alembic import op
from sqlalchemy import text


revision = "0009_shadow_and_delayed_labels"
down_revision = "0008_model_governance_registry"
branch_labels = None
depends_on = None


def upgrade() -> None:
    import sqlalchemy as sa

    from fraudlens.storage import (
        ModelShadowAssignment,
        ModelShadowPrediction,
        TransactionLabelEvent,
    )

    op.add_column(
        "transaction_events",
        sa.Column("model_version_id", sa.String(64), nullable=True),
    )
    connection = op.get_bind()
    if connection.dialect.name == "sqlite":
        with op.batch_alter_table("transaction_events") as batch:
            batch.create_foreign_key(
                "fk_transaction_events_model_version_id",
                "model_versions",
                ["model_version_id"],
                ["model_version"],
            )
        # SQLite batch table recreation drops triggers; restore the event immutability guards.
        connection.execute(
            text(
                "CREATE TRIGGER IF NOT EXISTS fraudlens_events_no_update "
                "BEFORE UPDATE ON transaction_events "
                "BEGIN SELECT RAISE(ABORT, 'transaction_events are append-only'); END"
            )
        )
        connection.execute(
            text(
                "CREATE TRIGGER IF NOT EXISTS fraudlens_events_no_delete "
                "BEFORE DELETE ON transaction_events "
                "BEGIN SELECT RAISE(ABORT, 'transaction_events are append-only'); END"
            )
        )
    else:
        op.create_foreign_key(
            "fk_transaction_events_model_version_id",
            "transaction_events",
            "model_versions",
            ["model_version_id"],
            ["model_version"],
        )
    op.add_column(
        "transaction_events",
        sa.Column("score_kind", sa.String(40), nullable=False, server_default="uncalibrated_model_score"),
    )
    op.add_column(
        "transaction_events",
        sa.Column("decision_threshold", sa.Float, nullable=True),
    )
    op.create_index(
        "ix_transaction_events_model_version_id",
        "transaction_events",
        ["model_version_id"],
    )

    for model in (ModelShadowAssignment, ModelShadowPrediction, TransactionLabelEvent):
        model.__table__.create(bind=connection, checkfirst=True)

    pg_assignment = """
        CREATE OR REPLACE FUNCTION fraudlens_guard_model_shadow_assignment() RETURNS trigger
        LANGUAGE plpgsql AS $fn$ DECLARE expected_action text; BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'model shadow assignments cannot be deleted';
            END IF;
            IF TG_OP = 'UPDATE' AND (
                NEW.environment IS DISTINCT FROM OLD.environment
                OR NEW.model_version_id IS DISTINCT FROM OLD.model_version_id
                OR NEW.active IS NOT DISTINCT FROM OLD.active
            ) THEN
                RAISE EXCEPTION 'shadow assignment identity is immutable and state must change';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM model_versions
                WHERE model_version = NEW.model_version_id AND status = 'APPROVED'
            ) THEN
                RAISE EXCEPTION 'only approved models can be shadow assigned';
            END IF;
            IF NEW.active AND EXISTS (
                SELECT 1 FROM model_deployments
                WHERE environment = NEW.environment
                  AND active_model_version_id = NEW.model_version_id
            ) THEN
                RAISE EXCEPTION 'active champion cannot also be shadow assigned';
            END IF;
            expected_action := CASE WHEN NEW.active THEN 'SHADOW_START' ELSE 'SHADOW_STOP' END;
            IF NOT EXISTS (
                SELECT 1 FROM model_governance_events
                WHERE model_version_id = NEW.model_version_id
                  AND environment = NEW.environment
                  AND actor_user_id = NEW.updated_by_user_id
                  AND action = expected_action
            ) THEN
                RAISE EXCEPTION 'shadow assignment change requires a matching governance event';
            END IF;
            RETURN NEW;
        END; $fn$;
        DROP TRIGGER IF EXISTS model_shadow_assignments_guard ON model_shadow_assignments;
        CREATE TRIGGER model_shadow_assignments_guard
        BEFORE INSERT OR UPDATE OR DELETE ON model_shadow_assignments
        FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_model_shadow_assignment();
    """
    pg_prediction = """
        CREATE OR REPLACE FUNCTION fraudlens_guard_model_shadow_prediction() RETURNS trigger
        LANGUAGE plpgsql AS $fn$ BEGIN
            IF TG_OP = 'UPDATE' OR TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'model shadow predictions are append-only';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM transaction_events e
                JOIN model_versions v ON v.model_version = NEW.model_version_id
                WHERE e.id = NEW.transaction_event_id
                  AND e.tenant_id = NEW.tenant_id
                  AND v.status = 'APPROVED'
            ) THEN
                RAISE EXCEPTION 'shadow prediction must match a tenant event and approved model';
            END IF;
            IF NEW.prediction_status NOT IN ('SCORED', 'ERROR')
               OR (NEW.prediction_status = 'SCORED' AND NEW.model_score IS NULL)
               OR (NEW.prediction_status = 'ERROR' AND NEW.error_code IS NULL) THEN
                RAISE EXCEPTION 'shadow prediction status and score fields are inconsistent';
            END IF;
            RETURN NEW;
        END; $fn$;
        DROP TRIGGER IF EXISTS model_shadow_predictions_guard ON model_shadow_predictions;
        CREATE TRIGGER model_shadow_predictions_guard
        BEFORE INSERT OR UPDATE OR DELETE ON model_shadow_predictions
        FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_model_shadow_prediction();
    """
    pg_label = """
        CREATE OR REPLACE FUNCTION fraudlens_guard_transaction_label_event() RETURNS trigger
        LANGUAGE plpgsql AS $fn$ BEGIN
            IF TG_OP = 'UPDATE' OR TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'transaction label events are append-only';
            END IF;
            IF NEW.revision <> (
                SELECT COALESCE(MAX(revision), 0) + 1
                FROM transaction_label_events
                WHERE transaction_event_id = NEW.transaction_event_id
            ) OR NEW.rationale IS NULL OR length(btrim(NEW.rationale)) < 20
              OR NOT EXISTS (
                SELECT 1
                FROM transaction_events e
                JOIN cases c ON c.id = NEW.case_id
                JOIN users u ON u.id = NEW.actor_user_id
                WHERE e.id = NEW.transaction_event_id
                  AND e.case_id = NEW.case_id
                  AND e.tenant_id = NEW.tenant_id
                  AND c.tenant_id = NEW.tenant_id
                  AND c.status = NEW.label_code
                  AND u.tenant_id = NEW.tenant_id
                  AND u.role IN ('senior_investigator', 'security_admin')
                  AND ((NEW.label_code = 'CONFIRMED_FRAUD' AND NEW.label IS TRUE)
                    OR (NEW.label_code = 'FALSE_POSITIVE' AND NEW.label IS FALSE))
            ) THEN
                RAISE EXCEPTION 'adjudicated label does not match its tenant, case, actor or revision';
            END IF;
            RETURN NEW;
        END; $fn$;
        DROP TRIGGER IF EXISTS transaction_label_events_guard ON transaction_label_events;
        CREATE TRIGGER transaction_label_events_guard
        BEFORE INSERT OR UPDATE OR DELETE ON transaction_label_events
        FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_transaction_label_event();
    """

    if connection.dialect.name == "postgresql":
        connection.execute(text(pg_assignment))
        connection.execute(text(pg_prediction))
        connection.execute(text(pg_label))
        predicate = "tenant_id = NULLIF(current_setting('fraudlens.tenant_id', true), '')::integer"
        for table in ("model_shadow_predictions", "transaction_label_events"):
            connection.execute(text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
            connection.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
            connection.execute(text(f"DROP POLICY IF EXISTS fraudlens_tenant_scope ON {table}"))
            connection.execute(
                text(
                    f"CREATE POLICY fraudlens_tenant_scope ON {table} "
                    f"USING ({predicate}) WITH CHECK ({predicate})"
                )
            )
    elif connection.dialect.name == "sqlite":
        sqlite_statements = [
            """CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_predictions_insert_guard
            BEFORE INSERT ON model_shadow_predictions
            WHEN NOT EXISTS (
                SELECT 1 FROM transaction_events e
                JOIN model_versions v ON v.model_version = NEW.model_version_id
                WHERE e.id = NEW.transaction_event_id
                  AND e.tenant_id = NEW.tenant_id
                  AND v.status = 'APPROVED'
            )
             OR (NEW.prediction_status = 'SCORED' AND NEW.model_score IS NULL)
             OR (NEW.prediction_status = 'ERROR' AND NEW.error_code IS NULL)
             OR NEW.prediction_status NOT IN ('SCORED', 'ERROR')
            BEGIN SELECT RAISE(ABORT, 'shadow prediction must match a tenant event and approved model'); END""",
            """CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_predictions_no_update
            BEFORE UPDATE ON model_shadow_predictions
            BEGIN SELECT RAISE(ABORT, 'model_shadow_predictions are append-only'); END""",
            """CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_predictions_no_delete
            BEFORE DELETE ON model_shadow_predictions
            BEGIN SELECT RAISE(ABORT, 'model_shadow_predictions are append-only'); END""",
            """CREATE TRIGGER IF NOT EXISTS fraudlens_label_events_insert_guard
            BEFORE INSERT ON transaction_label_events
            WHEN NEW.revision != (
                SELECT COALESCE(MAX(revision), 0) + 1 FROM transaction_label_events
                WHERE transaction_event_id = NEW.transaction_event_id
            )
             OR NOT EXISTS (
                SELECT 1 FROM transaction_events e
                JOIN cases c ON c.id = NEW.case_id
                JOIN users u ON u.id = NEW.actor_user_id
                WHERE e.id = NEW.transaction_event_id
                  AND e.case_id = NEW.case_id
                  AND e.tenant_id = NEW.tenant_id
                  AND c.tenant_id = NEW.tenant_id
                  AND c.status = NEW.label_code
                  AND u.tenant_id = NEW.tenant_id
                  AND u.role IN ('senior_investigator', 'security_admin')
                  AND NEW.rationale IS NOT NULL
                  AND length(trim(NEW.rationale)) >= 20
                  AND ((NEW.label_code = 'CONFIRMED_FRAUD' AND NEW.label = 1)
                    OR (NEW.label_code = 'FALSE_POSITIVE' AND NEW.label = 0))
            )
            BEGIN SELECT RAISE(ABORT, 'adjudicated label does not match its tenant, case, actor or revision'); END""",
            """CREATE TRIGGER IF NOT EXISTS fraudlens_label_events_no_update
            BEFORE UPDATE ON transaction_label_events
            BEGIN SELECT RAISE(ABORT, 'transaction_label_events are append-only'); END""",
            """CREATE TRIGGER IF NOT EXISTS fraudlens_label_events_no_delete
            BEFORE DELETE ON transaction_label_events
            BEGIN SELECT RAISE(ABORT, 'transaction_label_events are append-only'); END""",
            """CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_assignments_insert_guard
            BEFORE INSERT ON model_shadow_assignments
            WHEN NEW.active IS NOT 1
             OR NOT EXISTS (SELECT 1 FROM model_versions
                            WHERE model_version = NEW.model_version_id AND status = 'APPROVED')
             OR EXISTS (SELECT 1 FROM model_deployments
                        WHERE environment = NEW.environment
                          AND active_model_version_id = NEW.model_version_id)
             OR NOT EXISTS (SELECT 1 FROM model_governance_events
                            WHERE model_version_id = NEW.model_version_id
                              AND environment = NEW.environment
                              AND actor_user_id = NEW.updated_by_user_id
                              AND action = 'SHADOW_START')
            BEGIN SELECT RAISE(ABORT, 'shadow assignment requires an approved model and audit event'); END""",
            """CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_assignments_update_guard
            BEFORE UPDATE ON model_shadow_assignments
            WHEN NEW.environment IS NOT OLD.environment
             OR NEW.model_version_id IS NOT OLD.model_version_id
             OR NEW.active IS OLD.active
             OR NOT EXISTS (SELECT 1 FROM model_versions
                            WHERE model_version = NEW.model_version_id AND status = 'APPROVED')
             OR (NEW.active = 1 AND EXISTS (
                 SELECT 1 FROM model_deployments
                 WHERE environment = NEW.environment
                   AND active_model_version_id = NEW.model_version_id
             ))
             OR NOT EXISTS (SELECT 1 FROM model_governance_events
                            WHERE model_version_id = NEW.model_version_id
                              AND environment = NEW.environment
                              AND actor_user_id = NEW.updated_by_user_id
                              AND action = CASE WHEN NEW.active = 1 THEN 'SHADOW_START' ELSE 'SHADOW_STOP' END)
            BEGIN SELECT RAISE(ABORT, 'shadow assignment changes require a matching governance event'); END""",
            """CREATE TRIGGER IF NOT EXISTS fraudlens_shadow_assignments_no_delete
            BEFORE DELETE ON model_shadow_assignments
            BEGIN SELECT RAISE(ABORT, 'model shadow assignments cannot be deleted'); END""",
        ]
        for statement in sqlite_statements:
            connection.execute(text(statement))


def downgrade() -> None:
    raise RuntimeError(
        "Shadow-score and adjudicated-label evidence is append-only operational model-risk history. "
        "Use a forward migration or a verified restore rather than deleting it."
    )
