"""Create the global, environment-scoped signed model governance registry."""

from __future__ import annotations

from alembic import op
from sqlalchemy import text

revision = "0008_model_governance_registry"
down_revision = "0007_outbox_backpressure_index"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from fraudlens.storage import (
        ModelDeployment,
        ModelGovernanceChainHead,
        ModelGovernanceEvent,
        ModelVersion,
    )

    connection = op.get_bind()
    for model in (
        ModelVersion,
        ModelDeployment,
        ModelGovernanceEvent,
        ModelGovernanceChainHead,
    ):
        model.__table__.create(bind=connection, checkfirst=True)

    connection.execute(
        text(
            "INSERT INTO model_governance_chain_head (id, event_hash) "
            "VALUES (1, :zero) ON CONFLICT (id) DO NOTHING"
        ),
        {"zero": "0" * 64},
    )

    if connection.dialect.name == "postgresql":
        connection.execute(
            text(
                "CREATE OR REPLACE FUNCTION fraudlens_reject_model_governance_mutation() "
                "RETURNS trigger LANGUAGE plpgsql AS $fn$ BEGIN "
                "RAISE EXCEPTION 'model governance history is append-only'; "
                "RETURN NULL; END; $fn$"
            )
        )
        connection.execute(
            text("DROP TRIGGER IF EXISTS model_governance_events_append_only ON model_governance_events")
        )
        connection.execute(
            text(
                "CREATE TRIGGER model_governance_events_append_only "
                "BEFORE UPDATE OR DELETE ON model_governance_events "
                "FOR EACH ROW EXECUTE FUNCTION fraudlens_reject_model_governance_mutation()"
            )
        )

        connection.execute(text(
            "CREATE OR REPLACE FUNCTION fraudlens_guard_model_version() RETURNS trigger "
            "LANGUAGE plpgsql AS $fn$ BEGIN "
            "IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'registered model versions cannot be deleted'; "
            "ELSIF TG_OP = 'INSERT' THEN "
            "IF NEW.status IS DISTINCT FROM 'CANDIDATE' OR NEW.approved_by_user_id IS NOT NULL "
            "OR NEW.approved_at IS NOT NULL THEN "
            "RAISE EXCEPTION 'model versions must be registered as unapproved candidates'; "
            "END IF; RETURN NEW; END IF; "
            "IF (to_jsonb(NEW) - 'status' - 'approved_by_user_id' - 'approved_at') "
            "IS DISTINCT FROM (to_jsonb(OLD) - 'status' - 'approved_by_user_id' - 'approved_at') "
            "OR OLD.status IS DISTINCT FROM 'CANDIDATE' "
            "OR (NEW.status IS DISTINCT FROM 'APPROVED' AND NEW.status IS DISTINCT FROM 'REJECTED') "
            "THEN RAISE EXCEPTION 'model version metadata is immutable'; END IF; "
            "IF NEW.status = 'APPROVED' AND (NEW.approved_by_user_id IS NULL OR NEW.approved_at IS NULL "
            "OR NOT EXISTS (SELECT 1 FROM model_governance_events e "
            "WHERE e.model_version_id = NEW.model_version AND e.action = 'APPROVE' "
            "AND e.actor_user_id = NEW.approved_by_user_id)) "
            "THEN RAISE EXCEPTION 'model approval requires a matching governance event'; END IF; "
            "IF NEW.status = 'REJECTED' AND (NEW.approved_by_user_id IS NOT NULL OR NEW.approved_at IS NOT NULL "
            "OR NOT EXISTS (SELECT 1 FROM model_governance_events e "
            "WHERE e.model_version_id = NEW.model_version AND e.action = 'REJECT')) "
            "THEN RAISE EXCEPTION 'model rejection requires a matching governance event'; END IF; "
            "RETURN NEW; END; $fn$"
        ))
        connection.execute(text("DROP TRIGGER IF EXISTS model_versions_guard ON model_versions"))
        connection.execute(text(
            "CREATE TRIGGER model_versions_guard BEFORE INSERT OR UPDATE OR DELETE "
            "ON model_versions FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_model_version()"
        ))
        connection.execute(text(
            "CREATE OR REPLACE FUNCTION fraudlens_guard_model_deployment() RETURNS trigger "
            "LANGUAGE plpgsql AS $fn$ BEGIN "
            "IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'model deployment records cannot be deleted'; END IF; "
            "IF TG_OP = 'UPDATE' AND NEW.environment IS DISTINCT FROM OLD.environment "
            "THEN RAISE EXCEPTION 'deployment environment is immutable'; END IF; "
            "IF NEW.active_model_version_id IS NOT NULL AND ("
            "NOT EXISTS (SELECT 1 FROM model_versions v "
            "WHERE v.model_version = NEW.active_model_version_id AND v.status = 'APPROVED') "
            "OR NOT EXISTS (SELECT 1 FROM model_governance_events e "
            "WHERE e.model_version_id = NEW.active_model_version_id "
            "AND e.new_model_version_id = NEW.active_model_version_id "
            "AND e.environment = NEW.environment AND e.actor_user_id = NEW.updated_by_user_id "
            "AND e.action IN ('BOOTSTRAP', 'PROMOTE', 'ROLLBACK'))) "
            "THEN RAISE EXCEPTION 'model deployment requires an approved model and matching governance event'; "
            "END IF; "
            "IF TG_OP = 'UPDATE' AND NEW.active_model_version_id IS NOT DISTINCT FROM OLD.active_model_version_id "
            "THEN RAISE EXCEPTION 'model deployment pointer must change'; END IF; "
            "RETURN NEW; END; $fn$"
        ))
        connection.execute(text("DROP TRIGGER IF EXISTS model_deployments_guard ON model_deployments"))
        connection.execute(text(
            "CREATE TRIGGER model_deployments_guard BEFORE INSERT OR UPDATE OR DELETE "
            "ON model_deployments FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_model_deployment()"
        ))
        connection.execute(text(
            "CREATE OR REPLACE FUNCTION fraudlens_guard_model_governance_head() RETURNS trigger "
            "LANGUAGE plpgsql AS $fn$ BEGIN "
            "IF NEW.id IS DISTINCT FROM OLD.id OR NOT EXISTS "
            "(SELECT 1 FROM model_governance_events WHERE event_hash = NEW.event_hash) "
            "THEN RAISE EXCEPTION 'model governance chain head must reference a persisted event'; END IF; "
            "RETURN NEW; END; $fn$"
        ))
        connection.execute(text("DROP TRIGGER IF EXISTS model_governance_chain_head_guard ON model_governance_chain_head"))
        connection.execute(text(
            "CREATE TRIGGER model_governance_chain_head_guard BEFORE UPDATE "
            "ON model_governance_chain_head FOR EACH ROW "
            "EXECUTE FUNCTION fraudlens_guard_model_governance_head()"
        ))

    elif connection.dialect.name == "sqlite":
        connection.execute(
            text(
                "CREATE TRIGGER IF NOT EXISTS fraudlens_model_governance_no_update "
                "BEFORE UPDATE ON model_governance_events "
                "BEGIN SELECT RAISE(ABORT, 'model_governance_events are append-only'); END"
            )
        )
        connection.execute(
            text(
                "CREATE TRIGGER IF NOT EXISTS fraudlens_model_governance_no_delete "
                "BEFORE DELETE ON model_governance_events "
                "BEGIN SELECT RAISE(ABORT, 'model_governance_events are append-only'); END"
            )
        )
        connection.execute(text("CREATE TRIGGER IF NOT EXISTS fraudlens_model_versions_insert_guard\nBEFORE INSERT ON model_versions\nWHEN NEW.status IS NOT 'CANDIDATE' OR NEW.approved_by_user_id IS NOT NULL OR NEW.approved_at IS NOT NULL\nBEGIN SELECT RAISE(ABORT, 'model versions must be registered as unapproved candidates'); END"))
        connection.execute(text("CREATE TRIGGER IF NOT EXISTS fraudlens_model_versions_update_guard\nBEFORE UPDATE ON model_versions\nWHEN NEW.model_version IS NOT OLD.model_version\n OR NEW.artifact_sha256 IS NOT OLD.artifact_sha256\n OR NEW.manifest_sha256 IS NOT OLD.manifest_sha256\n OR NEW.artifact_relative_path IS NOT OLD.artifact_relative_path\n OR NEW.artifact_size_bytes IS NOT OLD.artifact_size_bytes\n OR NEW.training_run_id IS NOT OLD.training_run_id\n OR NEW.dataset_sha256 IS NOT OLD.dataset_sha256\n OR NEW.feature_schema_version IS NOT OLD.feature_schema_version\n OR NEW.champion_model IS NOT OLD.champion_model\n OR NEW.test_metrics IS NOT OLD.test_metrics\n OR NEW.registered_by_user_id IS NOT OLD.registered_by_user_id\n OR NEW.registration_reason IS NOT OLD.registration_reason\n OR NEW.created_at IS NOT OLD.created_at\n OR OLD.status IS NOT 'CANDIDATE'\n OR (NEW.status IS NOT 'APPROVED' AND NEW.status IS NOT 'REJECTED')\n OR (NEW.status = 'APPROVED' AND (\n      NEW.approved_by_user_id IS NULL OR NEW.approved_at IS NULL\n      OR NOT EXISTS (\n          SELECT 1 FROM model_governance_events\n          WHERE model_version_id = NEW.model_version\n            AND action = 'APPROVE'\n            AND actor_user_id = NEW.approved_by_user_id\n      )\n ))\n OR (NEW.status = 'REJECTED' AND (\n      NEW.approved_by_user_id IS NOT NULL OR NEW.approved_at IS NOT NULL\n      OR NOT EXISTS (\n          SELECT 1 FROM model_governance_events\n          WHERE model_version_id = NEW.model_version AND action = 'REJECT'\n      )\n ))\nBEGIN SELECT RAISE(ABORT, 'model version metadata is immutable and status transitions require an audit event'); END"))
        connection.execute(text("CREATE TRIGGER IF NOT EXISTS fraudlens_model_versions_no_delete\nBEFORE DELETE ON model_versions\nBEGIN SELECT RAISE(ABORT, 'registered model versions cannot be deleted'); END"))
        connection.execute(text("CREATE TRIGGER IF NOT EXISTS fraudlens_model_deployments_insert_guard\nBEFORE INSERT ON model_deployments\nWHEN NEW.active_model_version_id IS NOT NULL\n AND (\n      NOT EXISTS (SELECT 1 FROM model_versions\n                  WHERE model_version = NEW.active_model_version_id AND status = 'APPROVED')\n      OR NOT EXISTS (SELECT 1 FROM model_governance_events\n                     WHERE model_version_id = NEW.active_model_version_id\n                       AND new_model_version_id = NEW.active_model_version_id\n                       AND environment = NEW.environment\n                       AND actor_user_id = NEW.updated_by_user_id\n                       AND action IN ('BOOTSTRAP', 'PROMOTE', 'ROLLBACK'))\n )\nBEGIN SELECT RAISE(ABORT, 'active model deployments require an approved model and a matching governance event'); END"))
        connection.execute(text("CREATE TRIGGER IF NOT EXISTS fraudlens_model_deployments_update_guard\nBEFORE UPDATE ON model_deployments\nWHEN NEW.environment IS NOT OLD.environment\n OR NEW.active_model_version_id IS NULL\n OR NEW.active_model_version_id IS OLD.active_model_version_id\n OR NOT EXISTS (SELECT 1 FROM model_versions\n                WHERE model_version = NEW.active_model_version_id AND status = 'APPROVED')\n OR NOT EXISTS (SELECT 1 FROM model_governance_events\n                WHERE model_version_id = NEW.active_model_version_id\n                  AND new_model_version_id = NEW.active_model_version_id\n                  AND environment = NEW.environment\n                  AND actor_user_id = NEW.updated_by_user_id\n                  AND action IN ('BOOTSTRAP', 'PROMOTE', 'ROLLBACK'))\nBEGIN SELECT RAISE(ABORT, 'model deployment changes require an approved model and matching governance event'); END"))
        connection.execute(text("CREATE TRIGGER IF NOT EXISTS fraudlens_model_deployments_no_delete\nBEFORE DELETE ON model_deployments\nBEGIN SELECT RAISE(ABORT, 'model deployment records cannot be deleted'); END"))
        connection.execute(text("CREATE TRIGGER IF NOT EXISTS fraudlens_model_governance_head_insert_guard\nBEFORE INSERT ON model_governance_chain_head\nWHEN NEW.id IS NOT 1 OR NEW.event_hash IS NOT '0000000000000000000000000000000000000000000000000000000000000000'\nBEGIN SELECT RAISE(ABORT, 'model governance chain head must start at the zero hash'); END"))
        connection.execute(text("CREATE TRIGGER IF NOT EXISTS fraudlens_model_governance_head_update_guard\nBEFORE UPDATE ON model_governance_chain_head\nWHEN NEW.id IS NOT OLD.id\n OR NOT EXISTS (SELECT 1 FROM model_governance_events WHERE event_hash = NEW.event_hash)\nBEGIN SELECT RAISE(ABORT, 'model governance chain head must reference a persisted event'); END"))


def downgrade() -> None:
    raise RuntimeError(
        "Model governance records and deployment history are operational audit evidence. "
        "Use a forward migration or a verified restore rather than deleting them."
    )
