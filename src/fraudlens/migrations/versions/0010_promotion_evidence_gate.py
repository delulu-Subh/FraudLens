"""Enforce evidence-backed model promotion in the database."""

from __future__ import annotations

from alembic import op
from sqlalchemy import text


revision = "0010_promotion_evidence_gate"
down_revision = "0009_shadow_and_delayed_labels"
branch_labels = None
depends_on = None


def upgrade() -> None:
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        connection.execute(text("""
            CREATE OR REPLACE FUNCTION fraudlens_promotion_evidence_valid(p_payload jsonb)
            RETURNS boolean
            LANGUAGE plpgsql
            AS $fn$
            DECLARE
                v_evaluated_at timestamptz;
                v_expires_at timestamptz;
                v_labeled bigint;
                v_positive bigint;
                v_negative bigint;
                v_coverage double precision;
                v_ap_delta double precision;
                v_brier_delta double precision;
            BEGIN
                IF jsonb_typeof(p_payload) IS DISTINCT FROM 'object'
                   OR p_payload->>'gate' IS DISTINCT FROM 'ELIGIBLE_FOR_HUMAN_REVIEW'
                   OR p_payload->'calibrated' IS DISTINCT FROM 'true'::jsonb
                   OR (p_payload->>'cohort_sha256') !~ '^[0-9a-f]{64}$'
                   OR (p_payload->>'report_sha256') !~ '^[0-9a-f]{64}$'
                THEN RETURN false; END IF;
                v_evaluated_at := (p_payload->>'evaluated_at')::timestamptz;
                v_expires_at := (p_payload->>'expires_at')::timestamptz;
                v_labeled := (p_payload->>'labeled_count')::bigint;
                v_positive := (p_payload->>'positive_count')::bigint;
                v_negative := (p_payload->>'negative_count')::bigint;
                v_coverage := (p_payload->>'paired_coverage')::double precision;
                v_ap_delta := (p_payload->>'average_precision_delta')::double precision;
                v_brier_delta := (p_payload->>'brier_score_delta')::double precision;
                RETURN
                    v_evaluated_at >= now() - interval '14 days'
                    AND v_evaluated_at <= now() + interval '1 minute'
                    AND v_expires_at > now()
                    AND v_expires_at <= v_evaluated_at + interval '14 days'
                    AND v_labeled >= 500
                    AND v_positive >= 25
                    AND v_negative >= 25
                    AND v_coverage >= 0.95 AND v_coverage <= 1.0
                    AND v_ap_delta >= -0.01 AND v_ap_delta <= 1.0
                    AND v_brier_delta >= -1.0 AND v_brier_delta <= 0.005;
            EXCEPTION WHEN OTHERS THEN
                RETURN false;
            END;
            $fn$
        """))
        connection.execute(text("""
            CREATE OR REPLACE FUNCTION fraudlens_guard_model_governance_promotion_event()
            RETURNS trigger
            LANGUAGE plpgsql
            AS $fn$
            DECLARE
                v_role text;
                v_current_champion text;
                v_evidence_id bigint;
                v_evidence model_governance_events%ROWTYPE;
            BEGIN
                IF NEW.action NOT IN ('EVIDENCE_RECORDED', 'PROMOTE', 'BOOTSTRAP', 'ROLLBACK') THEN
                    RETURN NEW;
                END IF;
                SELECT role INTO v_role FROM users WHERE id = NEW.actor_user_id;
                IF v_role IS DISTINCT FROM 'platform_security_admin'
                   AND v_role IS DISTINCT FROM 'platform_ml_engineer' THEN
                    RAISE EXCEPTION 'model promotion governance requires a platform operator';
                END IF;

                IF NEW.action = 'EVIDENCE_RECORDED' THEN
                    IF v_role IS DISTINCT FROM 'platform_ml_engineer'
                       OR NEW.environment IS NULL
                       OR NEW.previous_model_version_id IS NULL
                       OR NEW.previous_model_version_id = NEW.model_version_id
                       OR NOT EXISTS (
                           SELECT 1 FROM model_versions v
                           JOIN model_deployments d
                             ON d.environment = NEW.environment
                            AND d.active_model_version_id = NEW.previous_model_version_id
                           JOIN model_shadow_assignments a
                             ON a.environment = NEW.environment
                            AND a.model_version_id = NEW.model_version_id
                            AND a.active IS TRUE
                           WHERE v.model_version = NEW.model_version_id
                             AND v.status = 'APPROVED'
                       )
                       OR NOT fraudlens_promotion_evidence_valid(NEW.rationale::jsonb)
                    THEN
                        RAISE EXCEPTION 'promotion evidence must be eligible, fresh and tied to the active champion and shadow candidate';
                    END IF;
                    RETURN NEW;
                END IF;

                IF v_role IS DISTINCT FROM 'platform_security_admin' THEN
                    RAISE EXCEPTION 'only a platform security administrator may change model deployment';
                END IF;

                IF NEW.action = 'BOOTSTRAP' THEN
                    IF NEW.previous_model_version_id IS NOT NULL
                       OR NEW.environment IS NULL
                       OR NOT EXISTS (
                           SELECT 1 FROM model_versions
                           WHERE model_version = NEW.model_version_id AND status = 'APPROVED'
                       )
                       OR EXISTS (
                           SELECT 1 FROM model_deployments
                           WHERE environment = NEW.environment
                             AND active_model_version_id IS NOT NULL
                       )
                    THEN
                        RAISE EXCEPTION 'bootstrap deployment is permitted only for the first approved model';
                    END IF;
                    RETURN NEW;
                END IF;

                IF NEW.action = 'PROMOTE' THEN
                    IF NEW.environment IS NULL
                       OR NEW.previous_model_version_id IS NULL
                       OR NEW.previous_model_version_id = NEW.model_version_id
                       OR substring(NEW.rationale from '^\\[evidence:([0-9]+)\\] .+$') IS NULL
                    THEN
                        RAISE EXCEPTION 'model promotion requires a referenced evidence event';
                    END IF;
                    v_evidence_id := substring(NEW.rationale from '^\\[evidence:([0-9]+)\\] .+$')::bigint;
                    SELECT * INTO v_evidence FROM model_governance_events WHERE id = v_evidence_id;
                    IF v_evidence.id IS NULL
                       OR v_evidence.action IS DISTINCT FROM 'EVIDENCE_RECORDED'
                       OR v_evidence.model_version_id IS DISTINCT FROM NEW.model_version_id
                       OR v_evidence.previous_model_version_id IS DISTINCT FROM NEW.previous_model_version_id
                       OR v_evidence.environment IS DISTINCT FROM NEW.environment
                       OR v_evidence.actor_user_id = NEW.actor_user_id
                       OR NOT fraudlens_promotion_evidence_valid(v_evidence.rationale::jsonb)
                       OR NOT EXISTS (
                           SELECT 1 FROM model_deployments
                           WHERE environment = NEW.environment
                             AND active_model_version_id = NEW.previous_model_version_id
                       )
                       OR NOT EXISTS (
                           SELECT 1 FROM model_versions
                           WHERE model_version = NEW.model_version_id AND status = 'APPROVED'
                       )
                    THEN
                        RAISE EXCEPTION 'model promotion does not have current independent eligible evidence';
                    END IF;
                    RETURN NEW;
                END IF;

                IF NEW.action = 'ROLLBACK' THEN
                    IF NOT EXISTS (
                        SELECT 1 FROM model_versions
                        WHERE model_version = NEW.model_version_id AND status = 'APPROVED'
                    ) OR NOT EXISTS (
                        SELECT 1 FROM model_governance_events
                        WHERE new_model_version_id = NEW.model_version_id
                          AND action IN ('BOOTSTRAP', 'PROMOTE', 'ROLLBACK')
                    ) THEN
                        RAISE EXCEPTION 'rollback requires a previously deployed approved model';
                    END IF;
                    RETURN NEW;
                END IF;
                RETURN NEW;
            END;
            $fn$
        """))
        connection.execute(text("DROP TRIGGER IF EXISTS model_governance_promotion_gate ON model_governance_events"))
        connection.execute(text("""
            CREATE TRIGGER model_governance_promotion_gate
            BEFORE INSERT ON model_governance_events
            FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_model_governance_promotion_event()
        """))
        connection.execute(text("""
            CREATE OR REPLACE FUNCTION fraudlens_guard_model_deployment() RETURNS trigger
            LANGUAGE plpgsql AS $fn$
            DECLARE expected_previous text;
            BEGIN
                IF TG_OP = 'DELETE' THEN
                    RAISE EXCEPTION 'model deployment records cannot be deleted';
                END IF;
                IF TG_OP = 'UPDATE' AND NEW.environment IS DISTINCT FROM OLD.environment THEN
                    RAISE EXCEPTION 'deployment environment is immutable';
                END IF;
                expected_previous := CASE WHEN TG_OP = 'UPDATE' THEN OLD.active_model_version_id ELSE NULL END;
                IF NEW.active_model_version_id IS NOT NULL AND (
                    NOT EXISTS (
                        SELECT 1 FROM model_versions v
                        WHERE v.model_version = NEW.active_model_version_id AND v.status = 'APPROVED'
                    )
                    OR NOT EXISTS (
                        SELECT 1 FROM model_governance_events e
                        WHERE e.model_version_id = NEW.active_model_version_id
                          AND e.new_model_version_id = NEW.active_model_version_id
                          AND e.environment = NEW.environment
                          AND e.actor_user_id = NEW.updated_by_user_id
                          AND e.previous_model_version_id IS NOT DISTINCT FROM expected_previous
                          AND (
                              (e.action = 'BOOTSTRAP' AND expected_previous IS NULL)
                              OR e.action IN ('PROMOTE', 'ROLLBACK')
                          )
                    )
                ) THEN
                    RAISE EXCEPTION 'model deployment requires an approved model and an exact matching governance event';
                END IF;
                IF TG_OP = 'UPDATE' AND NEW.active_model_version_id IS NOT DISTINCT FROM OLD.active_model_version_id THEN
                    RAISE EXCEPTION 'model deployment pointer must change';
                END IF;
                RETURN NEW;
            END;
            $fn$
        """))
    elif connection.dialect.name == "sqlite":
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_governance_evidence_insert_guard
            BEFORE INSERT ON model_governance_events
            WHEN NEW.action = 'EVIDENCE_RECORDED'
             AND (
                NOT json_valid(NEW.rationale)
                OR NOT EXISTS (
                    SELECT 1
                    FROM model_versions v
                    JOIN model_deployments d
                      ON d.environment = NEW.environment
                     AND d.active_model_version_id = NEW.previous_model_version_id
                    JOIN model_shadow_assignments a
                      ON a.environment = NEW.environment
                     AND a.model_version_id = NEW.model_version_id
                     AND a.active = 1
                    JOIN users u ON u.id = NEW.actor_user_id
                    WHERE v.model_version = NEW.model_version_id
                      AND v.status = 'APPROVED'
                      AND NEW.environment IS NOT NULL
                      AND NEW.previous_model_version_id IS NOT NULL
                      AND NEW.previous_model_version_id != NEW.model_version_id
                      AND u.role = 'platform_ml_engineer'
                      AND json_type(NEW.rationale) = 'object'
                      AND json_extract(NEW.rationale, '$.gate') = 'ELIGIBLE_FOR_HUMAN_REVIEW'
                      AND json_extract(NEW.rationale, '$.calibrated') = 1
                      AND length(json_extract(NEW.rationale, '$.cohort_sha256')) = 64
                      AND json_extract(NEW.rationale, '$.cohort_sha256') NOT GLOB '*[^0-9a-f]*'
                      AND length(json_extract(NEW.rationale, '$.report_sha256')) = 64
                      AND json_extract(NEW.rationale, '$.report_sha256') NOT GLOB '*[^0-9a-f]*'
                      AND CAST(json_extract(NEW.rationale, '$.labeled_count') AS INTEGER) >= 500
                      AND CAST(json_extract(NEW.rationale, '$.positive_count') AS INTEGER) >= 25
                      AND CAST(json_extract(NEW.rationale, '$.negative_count') AS INTEGER) >= 25
                      AND CAST(json_extract(NEW.rationale, '$.paired_coverage') AS REAL) >= 0.95
                      AND CAST(json_extract(NEW.rationale, '$.paired_coverage') AS REAL) <= 1.0
                      AND CAST(json_extract(NEW.rationale, '$.average_precision_delta') AS REAL) >= -0.01
                      AND CAST(json_extract(NEW.rationale, '$.average_precision_delta') AS REAL) <= 1.0
                      AND CAST(json_extract(NEW.rationale, '$.brier_score_delta') AS REAL) >= -1.0
                      AND CAST(json_extract(NEW.rationale, '$.brier_score_delta') AS REAL) <= 0.005
                      AND julianday(json_extract(NEW.rationale, '$.evaluated_at')) >= julianday('now', '-14 days')
                      AND julianday(json_extract(NEW.rationale, '$.evaluated_at')) <= julianday('now', '+1 minute')
                      AND julianday(json_extract(NEW.rationale, '$.expires_at')) > julianday('now')
                      AND julianday(json_extract(NEW.rationale, '$.expires_at'))
                          <= julianday(json_extract(NEW.rationale, '$.evaluated_at')) + 14.0
                )
             )
            BEGIN SELECT RAISE(ABORT, 'promotion evidence must be eligible, fresh and tied to the active champion and shadow candidate'); END
        """))
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_governance_promote_insert_guard
            BEFORE INSERT ON model_governance_events
            WHEN NEW.action = 'PROMOTE'
             AND (
                substr(NEW.rationale, 1, 10) != '[evidence:'
                OR instr(NEW.rationale, '] ') <= 10
                OR NOT EXISTS (
                    SELECT 1
                    FROM model_governance_events e
                    JOIN model_deployments d
                      ON d.environment = NEW.environment
                     AND d.active_model_version_id = NEW.previous_model_version_id
                    JOIN model_versions v
                      ON v.model_version = NEW.model_version_id AND v.status = 'APPROVED'
                    JOIN users u ON u.id = NEW.actor_user_id
                    WHERE e.id = CAST(substr(NEW.rationale, 11, instr(NEW.rationale, ']') - 11) AS INTEGER)
                      AND e.action = 'EVIDENCE_RECORDED'
                      AND e.model_version_id = NEW.model_version_id
                      AND e.previous_model_version_id = NEW.previous_model_version_id
                      AND e.environment = NEW.environment
                      AND e.actor_user_id != NEW.actor_user_id
                      AND u.role = 'platform_security_admin'
                      AND json_valid(e.rationale)
                      AND json_extract(e.rationale, '$.gate') = 'ELIGIBLE_FOR_HUMAN_REVIEW'
                      AND json_extract(e.rationale, '$.calibrated') = 1
                      AND length(json_extract(e.rationale, '$.cohort_sha256')) = 64
                      AND json_extract(e.rationale, '$.cohort_sha256') NOT GLOB '*[^0-9a-f]*'
                      AND length(json_extract(e.rationale, '$.report_sha256')) = 64
                      AND json_extract(e.rationale, '$.report_sha256') NOT GLOB '*[^0-9a-f]*'
                      AND CAST(json_extract(e.rationale, '$.labeled_count') AS INTEGER) >= 500
                      AND CAST(json_extract(e.rationale, '$.positive_count') AS INTEGER) >= 25
                      AND CAST(json_extract(e.rationale, '$.negative_count') AS INTEGER) >= 25
                      AND CAST(json_extract(e.rationale, '$.paired_coverage') AS REAL) >= 0.95
                      AND CAST(json_extract(e.rationale, '$.average_precision_delta') AS REAL) >= -0.01
                      AND CAST(json_extract(e.rationale, '$.brier_score_delta') AS REAL) <= 0.005
                      AND julianday(json_extract(e.rationale, '$.evaluated_at')) >= julianday('now', '-14 days')
                      AND julianday(json_extract(e.rationale, '$.evaluated_at')) <= julianday('now', '+1 minute')
                      AND julianday(json_extract(e.rationale, '$.expires_at')) > julianday('now')
                )
             )
            BEGIN SELECT RAISE(ABORT, 'model promotion requires current independent eligible evidence'); END
        """))
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_governance_bootstrap_insert_guard
            BEFORE INSERT ON model_governance_events
            WHEN NEW.action = 'BOOTSTRAP'
             AND (
                NEW.previous_model_version_id IS NOT NULL
                OR NOT EXISTS (
                    SELECT 1 FROM model_versions v
                    JOIN users u ON u.id = NEW.actor_user_id
                    WHERE v.model_version = NEW.model_version_id
                      AND v.status = 'APPROVED'
                      AND u.role = 'platform_security_admin'
                )
                OR EXISTS (
                    SELECT 1 FROM model_deployments
                    WHERE environment = NEW.environment
                      AND active_model_version_id IS NOT NULL
                )
             )
            BEGIN SELECT RAISE(ABORT, 'bootstrap deployment is permitted only for the first approved model'); END
        """))
        connection.execute(text("""
            CREATE TRIGGER IF NOT EXISTS fraudlens_governance_rollback_insert_guard
            BEFORE INSERT ON model_governance_events
            WHEN NEW.action = 'ROLLBACK'
             AND (
                NOT EXISTS (
                    SELECT 1 FROM users WHERE id = NEW.actor_user_id AND role = 'platform_security_admin'
                )
                OR NOT EXISTS (
                    SELECT 1 FROM model_versions
                    WHERE model_version = NEW.model_version_id AND status = 'APPROVED'
                )
                OR NOT EXISTS (
                    SELECT 1 FROM model_governance_events
                    WHERE new_model_version_id = NEW.model_version_id
                      AND action IN ('BOOTSTRAP', 'PROMOTE', 'ROLLBACK')
                )
             )
            BEGIN SELECT RAISE(ABORT, 'rollback requires a previously deployed approved model'); END
        """))
        connection.execute(text("DROP TRIGGER IF EXISTS fraudlens_model_deployments_insert_guard"))
        connection.execute(text("""
            CREATE TRIGGER fraudlens_model_deployments_insert_guard
            BEFORE INSERT ON model_deployments
            WHEN NEW.active_model_version_id IS NOT NULL
             AND (
                NOT EXISTS (SELECT 1 FROM model_versions
                            WHERE model_version = NEW.active_model_version_id AND status = 'APPROVED')
                OR NOT EXISTS (
                    SELECT 1 FROM model_governance_events
                    WHERE model_version_id = NEW.active_model_version_id
                      AND new_model_version_id = NEW.active_model_version_id
                      AND environment = NEW.environment
                      AND actor_user_id = NEW.updated_by_user_id
                      AND previous_model_version_id IS NULL
                      AND action = 'BOOTSTRAP'
                )
             )
            BEGIN SELECT RAISE(ABORT, 'initial model deployment requires a bootstrap governance event'); END
        """))
        connection.execute(text("DROP TRIGGER IF EXISTS fraudlens_model_deployments_update_guard"))
        connection.execute(text("""
            CREATE TRIGGER fraudlens_model_deployments_update_guard
            BEFORE UPDATE ON model_deployments
            WHEN NEW.environment IS NOT OLD.environment
             OR NEW.active_model_version_id IS NULL
             OR NEW.active_model_version_id IS OLD.active_model_version_id
             OR NOT EXISTS (SELECT 1 FROM model_versions
                            WHERE model_version = NEW.active_model_version_id AND status = 'APPROVED')
             OR NOT EXISTS (
                SELECT 1 FROM model_governance_events
                WHERE model_version_id = NEW.active_model_version_id
                  AND new_model_version_id = NEW.active_model_version_id
                  AND environment = NEW.environment
                  AND actor_user_id = NEW.updated_by_user_id
                  AND previous_model_version_id IS OLD.active_model_version_id
                  AND action IN ('PROMOTE', 'ROLLBACK', 'BOOTSTRAP')
             )
            BEGIN SELECT RAISE(ABORT, 'model deployment changes require an exact matching governance event'); END
        """))
    else:
        raise RuntimeError(f"Unsupported migration dialect: {connection.dialect.name}")


def downgrade() -> None:
    raise RuntimeError(
        "Promotion evidence and governance trigger history are part of model-risk audit evidence. "
        "Use a forward migration or a verified restore rather than weakening an applied policy."
    )
