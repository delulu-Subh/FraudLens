"""Add OAuth2 producer access-token lookup storage."""

from __future__ import annotations

from alembic import op

revision = "0004_producer_oauth_access_tokens"
down_revision = "0003_oidc_investigator_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    connection = op.get_bind()
    from fraudlens.storage import ProducerAccessToken

    ProducerAccessToken.__table__.create(bind=connection, checkfirst=True)



def downgrade() -> None:
    raise RuntimeError(
        "Producer access tokens are security-critical issuance records. Use a forward "
        "migration or a verified restore rather than dropping them."
    )
