"""Persist verified issuer source lineage and enforce replay uniqueness."""

from __future__ import annotations

from alembic import op
from sqlalchemy import inspect, text

revision = "0005_signed_source_lineage"
down_revision = "0004_producer_oauth"
branch_labels = None
depends_on = None


def upgrade() -> None:
    connection = op.get_bind()
    existing = {
        column["name"] for column in inspect(connection).get_columns("transaction_events")
    }
    additions = {
        "source_system": "VARCHAR(80)",
        "source_record_id": "VARCHAR(255)",
        "source_version": "VARCHAR(80)",
        "source_key_id": "VARCHAR(80)",
        "provenance_verified": "BOOLEAN NOT NULL DEFAULT FALSE",
        "provenance": "JSON",
    }
    for name, ddl in additions.items():
        if name not in existing:
            connection.execute(
                text(f"ALTER TABLE transaction_events ADD COLUMN {name} {ddl}")
            )
    connection.execute(
        text(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_transaction_source_record "
            "ON transaction_events "
            "(tenant_id, producer_id, source_system, source_record_id)"
        )
    )


def downgrade() -> None:
    raise RuntimeError(
        "Verified source provenance is an audit/security record. Use a forward migration "
        "or a verified restore rather than deleting lineage columns."
    )
