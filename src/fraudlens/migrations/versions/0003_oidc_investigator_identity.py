"""Add explicit OIDC identity bindings for investigator accounts."""

from __future__ import annotations

from alembic import op
from sqlalchemy import inspect, text

revision = "0003_oidc_investigator_identity"
down_revision = "0002_transactional_outbox"
branch_labels = None
depends_on = None


def upgrade() -> None:
    connection = op.get_bind()
    columns = {column["name"] for column in inspect(connection).get_columns("users")}
    if "oidc_issuer" not in columns:
        connection.execute(text("ALTER TABLE users ADD COLUMN oidc_issuer VARCHAR(255)"))
    if "oidc_subject" not in columns:
        connection.execute(text("ALTER TABLE users ADD COLUMN oidc_subject VARCHAR(255)"))
    connection.execute(
        text(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_users_oidc_identity "
            "ON users (oidc_issuer, oidc_subject)"
        )
    )


def downgrade() -> None:
    raise RuntimeError(
        "OIDC identity bindings are security-critical account links. Remove them through "
        "an explicit reviewed account migration instead of a destructive downgrade."
    )
