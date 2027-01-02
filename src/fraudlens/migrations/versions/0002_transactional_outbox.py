"""Add a tenant-scoped transactional outbox for durable broker delivery."""

from __future__ import annotations

from alembic import op
from sqlalchemy import MetaData, text

revision = "0002_transactional_outbox"
down_revision = "0001_fraudlens_bootstrap"
branch_labels = None
depends_on = None


def upgrade() -> None:
    connection = op.get_bind()

    # The bootstrap metadata may already have created this table on a fresh
    # install. Older databases at revision 0001 will create it here.
    from fraudlens.storage import OutboxEvent, Tenant

    # Include the referenced tenant table in metadata so SQLAlchemy can resolve
    # the outbox foreign key, but create only outbox_events in this revision.
    # The tenant table is owned by the bootstrap revision.
    outbox_metadata = MetaData()
    Tenant.__table__.to_metadata(outbox_metadata)
    outbox_table = OutboxEvent.__table__.to_metadata(outbox_metadata)
    # Keep revision 0002's table shape stable; the composite queue-depth index
    # belongs to the later revision 0007.
    for index in tuple(outbox_table.indexes):
        if index.name in {"ix_outbox_tenant_status", "ix_outbox_tenant_status_available"}:
            outbox_table.indexes.remove(index)
    outbox_table.create(bind=connection, checkfirst=True)

    if connection.dialect.name == "postgresql":
        connection.execute(text("ALTER TABLE outbox_events ENABLE ROW LEVEL SECURITY"))
        connection.execute(text("ALTER TABLE outbox_events FORCE ROW LEVEL SECURITY"))
        connection.execute(text("DROP POLICY IF EXISTS fraudlens_tenant_scope ON outbox_events"))
        predicate = (
            "tenant_id = NULLIF(current_setting('fraudlens.tenant_id', true), '')::integer"
        )
        connection.execute(
            text(
                "CREATE POLICY fraudlens_tenant_scope ON outbox_events "
                f"USING ({predicate}) WITH CHECK ({predicate})"
            )
        )


def downgrade() -> None:
    raise RuntimeError(
        "The transactional outbox contains delivery history. Restore from a verified backup "
        "or create a forward migration; do not drop the outbox during downgrade."
    )
