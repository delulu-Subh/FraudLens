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


def downgrade() -> None:
    raise RuntimeError(
        "Model governance records and deployment history are operational audit evidence. "
        "Use a forward migration or a verified restore rather than deleting them."
    )
