"""Index the per-tenant outbox high-water and dispatch predicates."""

from __future__ import annotations

from alembic import op
from sqlalchemy import text

revision = "0007_outbox_tenant_status_index"
down_revision = "0006_stream_consumer_receipts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.get_bind().execute(
        text(
            "CREATE INDEX IF NOT EXISTS ix_outbox_tenant_status "
            "ON outbox_events (tenant_id, status, available_at)"
        )
    )


def downgrade() -> None:
    raise RuntimeError(
        "The outbox queue-depth index is a required operational guard. Use a forward "
        "migration rather than dropping it from a production database."
    )
