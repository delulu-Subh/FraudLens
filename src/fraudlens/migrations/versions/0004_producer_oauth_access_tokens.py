"""Add tenant-scoped OAuth2 producer access-token storage."""

from __future__ import annotations

from alembic import op
from sqlalchemy import text

revision = "0004_producer_oauth_access_tokens"
down_revision = "0003_oidc_investigator_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    connection = op.get_bind()
    from fraudlens.storage import ProducerAccessToken

    ProducerAccessToken.__table__.create(bind=connection, checkfirst=True)
    if connection.dialect.name == "postgresql":
        connection.execute(
            text("ALTER TABLE producer_access_tokens ENABLE ROW LEVEL SECURITY")
        )
        connection.execute(
            text("ALTER TABLE producer_access_tokens FORCE ROW LEVEL SECURITY")
        )
        connection.execute(
            text("DROP POLICY IF EXISTS fraudlens_tenant_scope ON producer_access_tokens")
        )
        predicate = (
            "tenant_id = NULLIF(current_setting('fraudlens.tenant_id', true), '')::integer"
        )
        connection.execute(
            text(
                "CREATE POLICY fraudlens_tenant_scope ON producer_access_tokens "
                f"USING ({predicate}) WITH CHECK ({predicate})"
            )
        )


def downgrade() -> None:
    raise RuntimeError(
        "Producer access tokens are security-critical issuance records. Use a forward "
        "migration or a verified restore rather than dropping them."
    )
