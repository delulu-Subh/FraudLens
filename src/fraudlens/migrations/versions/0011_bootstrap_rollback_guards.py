"""Harden bootstrap metrics and environment-scoped rollback evidence."""

from __future__ import annotations

from alembic import op
from sqlalchemy import text

revision = "0011_bootstrap_rollback_guards"
down_revision = "0010_promotion_evidence_gate"
branch_labels = None
depends_on = None


def upgrade() -> None:
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        connection.execute(text("""
            CREATE OR REPLACE FUNCTION fraudlens_bootstrap_metrics_valid(
                p_metrics jsonb,
                p_champion_model text
            )
            RETURNS boolean
            LANGUAGE plpgsql
            IMMUTABLE
            AS $fn$
            DECLARE
                v_metrics jsonb;
            BEGIN
                IF p_metrics IS NULL OR jsonb_typeof(p_metrics) IS DISTINCT FROM 'object' THEN
                    RETURN false;
                END IF;
                v_metrics := p_metrics -> p_champion_model;
                IF jsonb_typeof(v_metrics) IS DISTINCT FROM 'object'
                   OR jsonb_typeof(v_metrics -> 'average_precision') IS DISTINCT FROM 'number'
                   OR jsonb_typeof(v_metrics -> 'roc_auc') IS DISTINCT FROM 'number'
                   OR jsonb_typeof(v_metrics -> 'brier_score') IS DISTINCT FROM 'number'
                   OR jsonb_typeof(v_metrics -> 'log_loss') IS DISTINCT FROM 'number'
                THEN
                    RETURN false;
                END IF;
                RETURN
                    (v_metrics ->> 'average_precision')::numeric BETWEEN 0 AND 1
                    AND (v_metrics ->> 'roc_auc')::numeric BETWEEN 0 AND 1
                    AND (v_metrics ->> 'brier_score')::numeric BETWEEN 0 AND 1
                    AND (v_metrics ->> 'log_loss')::numeric >= 0;
            EXCEPTION WHEN OTHERS THEN
                RETURN false;
            END;
            $fn$
        """))
        connection.execute(text("""
            CREATE OR REPLACE FUNCTION fraudlens_guard_bootstrap_rollback_event()
            RETURNS trigger
            LANGUAGE plpgsql
            AS $fn$
            DECLARE
                v_metrics_valid boolean;
            BEGIN
                IF NEW.action = 'BOOTSTRAP' THEN
                    SELECT fraudlens_bootstrap_metrics_valid(
                        test_metrics::jsonb,
                        champion_model
                    )
                    INTO v_metrics_valid
                    FROM model_versions
                    WHERE model_version = NEW.model_version_id
                      AND status = 'APPROVED';
                    IF v_metrics_valid IS DISTINCT FROM true THEN
                        RAISE EXCEPTION 'bootstrap requires signed held-out AP, ROC-AUC, Brier and log-loss metrics';
                    END IF;
                ELSIF NEW.action = 'ROLLBACK' THEN
                    IF NEW.environment IS NULL
                       OR NEW.previous_model_version_id IS NULL
                       OR NEW.previous_model_version_id = NEW.model_version_id
                       OR NOT EXISTS (
                           SELECT 1 FROM model_deployments
                           WHERE environment = NEW.environment
                             AND active_model_version_id = NEW.previous_model_version_id
                       )
                       OR NOT EXISTS (
                           SELECT 1 FROM model_versions
                           WHERE model_version = NEW.model_version_id
                             AND status = 'APPROVED'
                       )
                       OR NOT EXISTS (
                           SELECT 1 FROM model_governance_events
                           WHERE new_model_version_id = NEW.model_version_id
                             AND environment = NEW.environment
                             AND action IN ('BOOTSTRAP', 'PROMOTE', 'ROLLBACK')
                       )
                    THEN
                        RAISE EXCEPTION 'rollback requires a previously deployed approved model and an active predecessor in the same environment';
                    END IF;
                END IF;
                RETURN NEW;
            END;
            $fn$
        """))
        connection.execute(text("DROP TRIGGER IF EXISTS model_governance_bootstrap_rollback_hardening ON model_governance_events"))
        connection.execute(text("""
            CREATE TRIGGER model_governance_bootstrap_rollback_hardening
            BEFORE INSERT ON model_governance_events
            FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_bootstrap_rollback_event()
        """))
    elif connection.dialect.name == "sqlite":
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_governance_bootstrap_metrics_guard
            BEFORE INSERT ON model_governance_events
            WHEN NEW.action = 'BOOTSTRAP'
             AND NOT EXISTS (
                SELECT 1
                FROM model_versions v
                WHERE v.model_version = NEW.model_version_id
                  AND v.status = 'APPROVED'
                  AND json_valid(v.test_metrics)
                  AND json_type(v.test_metrics) = 'object'
                  AND EXISTS (
                    SELECT 1
                    FROM json_each(v.test_metrics) metric
                    WHERE metric.key = v.champion_model
                      AND json_type(metric.value) = 'object'
                      AND json_type(metric.value, '$.average_precision') IN ('integer', 'real')
                      AND json_type(metric.value, '$.roc_auc') IN ('integer', 'real')
                      AND json_type(metric.value, '$.brier_score') IN ('integer', 'real')
                      AND json_type(metric.value, '$.log_loss') IN ('integer', 'real')
                      AND CAST(json_extract(metric.value, '$.average_precision') AS REAL) BETWEEN 0 AND 1
                      AND CAST(json_extract(metric.value, '$.roc_auc') AS REAL) BETWEEN 0 AND 1
                      AND CAST(json_extract(metric.value, '$.brier_score') AS REAL) BETWEEN 0 AND 1
                      AND CAST(json_extract(metric.value, '$.log_loss') AS REAL) >= 0
                  )
             )
            BEGIN SELECT RAISE(ABORT, 'bootstrap requires signed held-out AP, ROC-AUC, Brier and log-loss metrics'); END
        """))
        connection.execute(text("DROP TRIGGER IF EXISTS fraudlens_governance_rollback_insert_guard"))
        connection.execute(text("""
            CREATE TRIGGER fraudlens_governance_rollback_insert_guard
            BEFORE INSERT ON model_governance_events
            WHEN NEW.action = 'ROLLBACK'
             AND (
                NOT EXISTS (
                    SELECT 1 FROM users WHERE id = NEW.actor_user_id AND role = 'platform_security_admin'
                )
                OR NEW.environment IS NULL
                OR NEW.previous_model_version_id IS NULL
                OR NEW.previous_model_version_id = NEW.model_version_id
                OR NOT EXISTS (
                    SELECT 1 FROM model_deployments
                    WHERE environment = NEW.environment
                      AND active_model_version_id = NEW.previous_model_version_id
                )
                OR NOT EXISTS (
                    SELECT 1 FROM model_versions
                    WHERE model_version = NEW.model_version_id AND status = 'APPROVED'
                )
                OR NOT EXISTS (
                    SELECT 1 FROM model_governance_events
                    WHERE new_model_version_id = NEW.model_version_id
                      AND environment = NEW.environment
                      AND action IN ('BOOTSTRAP', 'PROMOTE', 'ROLLBACK')
                )
             )
            BEGIN SELECT RAISE(ABORT, 'rollback requires a previously deployed approved model and an active predecessor in the same environment'); END
        """))
    else:
        raise RuntimeError(f"Unsupported migration dialect: {connection.dialect.name}")


def downgrade() -> None:
    raise RuntimeError(
        "Bootstrap and rollback guardrails are governance evidence. "
        "Use a forward migration or a verified restore rather than weakening an applied policy."
    )
