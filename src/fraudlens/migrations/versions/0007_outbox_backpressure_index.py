"""Index tenant outbox state for operational backpressure queries."""

from __future__ import annotations

from alembic import op

revision = "0007_outbox_backpressure_index"
down_revision = "0006_stream_consumer_receipts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_outbox_tenant_status_available",
        "outbox_events",
        ["tenant_id", "status", "available_at"],
        unique=False,
        if_not_exists=True,
    )


def downgrade() -> None:
    raise RuntimeError(
        "The outbox index is part of the operational queue contract. "
        "Use a forward migration rather than removing it during rollback."
    )
