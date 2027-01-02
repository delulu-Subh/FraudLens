"""Add tenant-scoped Redis Stream consumer idempotency receipts."""

from __future__ import annotations

from alembic import op
from sqlalchemy import text

revision = "0006_stream_consumer_receipts"
down_revision = "0005_signed_source_lineage"
branch_labels = None
depends_on = None


def upgrade() -> None:
    connection = op.get_bind()
    from fraudlens.storage import ConsumedEventReceipt

    ConsumedEventReceipt.__table__.create(bind=connection, checkfirst=True)
    if connection.dialect.name == "postgresql":
        connection.execute(
            text("ALTER TABLE consumed_event_receipts ENABLE ROW LEVEL SECURITY")
        )
        connection.execute(
            text("ALTER TABLE consumed_event_receipts FORCE ROW LEVEL SECURITY")
        )
        connection.execute(
            text(
                "DROP POLICY IF EXISTS fraudlens_tenant_scope "
                "ON consumed_event_receipts"
            )
        )
        predicate = (
            "tenant_id = NULLIF(current_setting('fraudlens.tenant_id', true), '')::integer"
        )
        connection.execute(
            text(
                "CREATE POLICY fraudlens_tenant_scope ON consumed_event_receipts "
                f"USING ({predicate}) WITH CHECK ({predicate})"
            )
        )


def downgrade() -> None:
    raise RuntimeError(
        "Consumer idempotency receipts are operational delivery history. Use a forward "
        "migration or a verified restore rather than deleting them."
    )
