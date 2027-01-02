"""Persist tenant-scoped financial investigations and immutable review history."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

revision = "0013_financial_investigations"
down_revision = "0012_monitoring_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    connection = op.get_bind()
    if not sa.inspect(connection).has_table("financial_investigations"):
        op.create_table(
            "financial_investigations",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id"), nullable=False),
            sa.Column("created_by_user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("title", sa.String(length=160), nullable=False),
            sa.Column("status", sa.String(length=24), nullable=False, server_default="OPEN"),
            sa.Column("source_filename", sa.String(length=255), nullable=True),
            sa.Column("report_version", sa.String(length=16), nullable=False),
            sa.Column("dataset_fingerprint_sha256", sa.String(length=64), nullable=False),
            sa.Column("transaction_count", sa.Integer(), nullable=False),
            sa.Column("finding_count", sa.Integer(), nullable=False),
            sa.Column("report", sa.JSON(), nullable=False),
            sa.Column("last_event_hash", sa.String(length=64), nullable=False, server_default="0000000000000000000000000000000000000000000000000000000000000000"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index(
            "ix_financial_investigations_tenant_created",
            "financial_investigations",
            ["tenant_id", "created_at"],
        )
        op.create_index(
            "ix_financial_investigations_tenant_status",
            "financial_investigations",
            ["tenant_id", "status"],
        )
        op.create_index("ix_financial_investigations_tenant_id", "financial_investigations", ["tenant_id"])
        op.create_index("ix_financial_investigations_status", "financial_investigations", ["status"])
        op.create_index(
            "ix_financial_investigations_dataset_fingerprint_sha256",
            "financial_investigations",
            ["dataset_fingerprint_sha256"],
        )
        op.create_index("ix_financial_investigations_created_at", "financial_investigations", ["created_at"])

    if not sa.inspect(connection).has_table("financial_investigation_findings"):
        op.create_table(
            "financial_investigation_findings",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column(
                "investigation_id",
                sa.String(length=36),
                sa.ForeignKey("financial_investigations.id", ondelete="RESTRICT"),
                nullable=False,
            ),
            sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id"), nullable=False),
            sa.Column("finding_key", sa.String(length=40), nullable=False),
            sa.Column("code", sa.String(length=80), nullable=False),
            sa.Column("category", sa.String(length=24), nullable=False),
            sa.Column("severity", sa.String(length=12), nullable=False),
            sa.Column("subject_type", sa.String(length=24), nullable=False),
            sa.Column("subject_ref", sa.Text(), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("transaction_refs", sa.JSON(), nullable=False),
            sa.Column("evidence", sa.JSON(), nullable=False),
            sa.Column("priority_score", sa.Float(), nullable=False),
            sa.Column("priority_band", sa.String(length=12), nullable=False),
            sa.Column("status", sa.String(length=24), nullable=False, server_default="UNREVIEWED"),
            sa.Column("review_rationale", sa.Text(), nullable=True),
            sa.Column("reviewed_by_user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
            sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint(
                "investigation_id",
                "finding_key",
                name="uq_financial_investigation_finding",
            ),
        )
        op.create_index(
            "ix_financial_investigation_findings_tenant_status",
            "financial_investigation_findings",
            ["tenant_id", "status"],
        )
        op.create_index(
            "ix_financial_investigation_findings_investigation_status",
            "financial_investigation_findings",
            ["investigation_id", "status"],
        )
        op.create_index("ix_financial_investigation_findings_investigation_id", "financial_investigation_findings", ["investigation_id"])
        op.create_index("ix_financial_investigation_findings_tenant_id", "financial_investigation_findings", ["tenant_id"])
        op.create_index("ix_financial_investigation_findings_code", "financial_investigation_findings", ["code"])
        op.create_index("ix_financial_investigation_findings_status", "financial_investigation_findings", ["status"])

    if not sa.inspect(connection).has_table("financial_investigation_events"):
        op.create_table(
            "financial_investigation_events",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column(
                "investigation_id",
                sa.String(length=36),
                sa.ForeignKey("financial_investigations.id", ondelete="RESTRICT"),
                nullable=False,
            ),
            sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id"), nullable=False),
            sa.Column("sequence", sa.Integer(), nullable=False),
            sa.Column("actor_user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
            sa.Column("actor", sa.String(length=120), nullable=False),
            sa.Column("action", sa.String(length=60), nullable=False),
            sa.Column("details", sa.JSON(), nullable=False),
            sa.Column("previous_hash", sa.String(length=64), nullable=False),
            sa.Column("event_hash", sa.String(length=64), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint(
                "investigation_id",
                "sequence",
                name="uq_financial_investigation_event_sequence",
            ),
            sa.UniqueConstraint("event_hash", name="uq_financial_investigation_event_hash"),
        )
        op.create_index(
            "ix_financial_investigation_events_tenant_investigation",
            "financial_investigation_events",
            ["tenant_id", "investigation_id", "sequence"],
        )
        op.create_index("ix_financial_investigation_events_investigation_id", "financial_investigation_events", ["investigation_id"])
        op.create_index("ix_financial_investigation_events_tenant_id", "financial_investigation_events", ["tenant_id"])
        op.create_index("ix_financial_investigation_events_created_at", "financial_investigation_events", ["created_at"])

    if connection.dialect.name == "postgresql":
        connection.execute(text("""
            CREATE OR REPLACE FUNCTION fraudlens_guard_financial_investigation()
            RETURNS trigger LANGUAGE plpgsql AS $fn$
            BEGIN
                IF TG_OP = 'DELETE' THEN
                    RAISE EXCEPTION 'financial investigation records are retained';
                END IF;
                IF NEW.id IS DISTINCT FROM OLD.id
                   OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                   OR NEW.created_by_user_id IS DISTINCT FROM OLD.created_by_user_id
                   OR NEW.source_filename IS DISTINCT FROM OLD.source_filename
                   OR NEW.report_version IS DISTINCT FROM OLD.report_version
                   OR NEW.dataset_fingerprint_sha256 IS DISTINCT FROM OLD.dataset_fingerprint_sha256
                   OR NEW.transaction_count IS DISTINCT FROM OLD.transaction_count
                   OR NEW.finding_count IS DISTINCT FROM OLD.finding_count
                   OR NEW.report::text IS DISTINCT FROM OLD.report::text
                   OR NEW.created_at IS DISTINCT FROM OLD.created_at
                   OR NEW.status NOT IN ('OPEN', 'IN_REVIEW', 'ESCALATED', 'CLOSED') THEN
                    RAISE EXCEPTION 'financial investigation evidence is immutable';
                END IF;
                IF NEW.last_event_hash IS DISTINCT FROM OLD.last_event_hash
                   AND NOT EXISTS (
                       SELECT 1 FROM financial_investigation_events e
                       WHERE e.investigation_id = OLD.id
                         AND e.tenant_id = OLD.tenant_id
                         AND e.previous_hash = OLD.last_event_hash
                         AND e.event_hash = NEW.last_event_hash
                   ) THEN
                    RAISE EXCEPTION 'financial investigation chain head requires a matching appended event';
                END IF;
                RETURN NEW;
            END; $fn$;
            CREATE TRIGGER financial_investigations_guard
            BEFORE UPDATE OR DELETE ON financial_investigations
            FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_financial_investigation();

            CREATE OR REPLACE FUNCTION fraudlens_guard_financial_investigation_finding()
            RETURNS trigger LANGUAGE plpgsql AS $fn$
            BEGIN
                IF TG_OP = 'DELETE' THEN
                    RAISE EXCEPTION 'financial investigation findings are retained';
                END IF;
                IF NOT EXISTS (
                    SELECT 1 FROM financial_investigations i
                    WHERE i.id = NEW.investigation_id AND i.tenant_id = NEW.tenant_id
                ) THEN
                    RAISE EXCEPTION 'finding must belong to an investigation in the same tenant';
                END IF;
                IF TG_OP = 'INSERT' AND (
                    NEW.status <> 'UNREVIEWED'
                    OR NEW.reviewed_by_user_id IS NOT NULL
                    OR NEW.reviewed_at IS NOT NULL
                    OR NEW.review_rationale IS NOT NULL
                ) THEN
                    RAISE EXCEPTION 'new findings must start unreviewed';
                END IF;
                IF TG_OP = 'UPDATE' AND (
                    NEW.id IS DISTINCT FROM OLD.id
                    OR NEW.investigation_id IS DISTINCT FROM OLD.investigation_id
                    OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
                    OR NEW.finding_key IS DISTINCT FROM OLD.finding_key
                    OR NEW.code IS DISTINCT FROM OLD.code
                    OR NEW.category IS DISTINCT FROM OLD.category
                    OR NEW.severity IS DISTINCT FROM OLD.severity
                    OR NEW.subject_type IS DISTINCT FROM OLD.subject_type
                    OR NEW.subject_ref IS DISTINCT FROM OLD.subject_ref
                    OR NEW.description IS DISTINCT FROM OLD.description
                    OR NEW.transaction_refs::text IS DISTINCT FROM OLD.transaction_refs::text
                    OR NEW.evidence::text IS DISTINCT FROM OLD.evidence::text
                    OR NEW.priority_score IS DISTINCT FROM OLD.priority_score
                    OR NEW.priority_band IS DISTINCT FROM OLD.priority_band
                    OR NEW.created_at IS DISTINCT FROM OLD.created_at
                    OR OLD.status IN ('SUPPORTED_PATTERN', 'NOT_SUPPORTED') AND (
                        NEW.status IS DISTINCT FROM OLD.status
                        OR NEW.review_rationale IS DISTINCT FROM OLD.review_rationale
                        OR NEW.reviewed_by_user_id IS DISTINCT FROM OLD.reviewed_by_user_id
                        OR NEW.reviewed_at IS DISTINCT FROM OLD.reviewed_at
                    )
                    OR NEW.reviewed_by_user_id IS NULL
                    OR NEW.reviewed_at IS NULL
                    OR length(btrim(coalesce(NEW.review_rationale, ''))) < 10
                    OR NOT EXISTS (
                        SELECT 1 FROM financial_investigation_events e
                        WHERE e.investigation_id = OLD.investigation_id
                          AND e.tenant_id = OLD.tenant_id
                          AND e.action = 'FINDING_DISPOSITION_CHANGED'
                          AND e.actor_user_id = NEW.reviewed_by_user_id
                          AND e.details ->> 'finding_key' = NEW.finding_key
                          AND e.details ->> 'status' = NEW.status
                          AND e.details ->> 'rationale' = NEW.review_rationale
                    )
                ) THEN
                    RAISE EXCEPTION 'finding evidence is immutable and every disposition needs an activity event';
                END IF;
                IF NEW.status NOT IN (
                    'UNREVIEWED', 'IN_REVIEW', 'NEEDS_MORE_INFO',
                    'ESCALATED', 'SUPPORTED_PATTERN', 'NOT_SUPPORTED'
                ) THEN
                    RAISE EXCEPTION 'invalid financial investigation finding status';
                END IF;
                IF NEW.reviewed_by_user_id IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM users u
                    WHERE u.id = NEW.reviewed_by_user_id AND u.tenant_id = NEW.tenant_id
                ) THEN
                    RAISE EXCEPTION 'finding reviewer must belong to the same tenant';
                END IF;
                IF NEW.status IN ('SUPPORTED_PATTERN', 'NOT_SUPPORTED') AND (
                    NEW.reviewed_by_user_id IS NULL
                    OR NEW.reviewed_at IS NULL
                    OR length(btrim(coalesce(NEW.review_rationale, ''))) < 20
                    OR NOT EXISTS (
                        SELECT 1 FROM users u
                        WHERE u.id = NEW.reviewed_by_user_id
                          AND u.tenant_id = NEW.tenant_id
                          AND u.role IN ('senior_investigator', 'security_admin')
                    )
                ) THEN
                    RAISE EXCEPTION 'final pattern dispositions require senior review and rationale';
                END IF;
                RETURN NEW;
            END; $fn$;
            CREATE TRIGGER financial_investigation_findings_guard
            BEFORE INSERT OR UPDATE OR DELETE ON financial_investigation_findings
            FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_financial_investigation_finding();

            CREATE OR REPLACE FUNCTION fraudlens_guard_financial_investigation_event_insert()
            RETURNS trigger LANGUAGE plpgsql AS $fn$
            BEGIN
                IF TG_OP <> 'INSERT' THEN
                    RAISE EXCEPTION 'financial investigation activity is append-only';
                END IF;
                IF NOT EXISTS (
                    SELECT 1 FROM financial_investigations i
                    WHERE i.id = NEW.investigation_id
                      AND i.tenant_id = NEW.tenant_id
                      AND i.last_event_hash = NEW.previous_hash
                ) THEN
                    RAISE EXCEPTION 'investigation activity must append to the current tenant hash chain';
                END IF;
                IF NEW.actor_user_id IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM users u
                    WHERE u.id = NEW.actor_user_id AND u.tenant_id = NEW.tenant_id
                ) THEN
                    RAISE EXCEPTION 'investigation activity actor must belong to the same tenant';
                END IF;
                IF NEW.sequence <> (
                    SELECT coalesce(max(e.sequence), 0) + 1
                    FROM financial_investigation_events e
                    WHERE e.investigation_id = NEW.investigation_id
                ) THEN
                    RAISE EXCEPTION 'investigation activity sequence is not contiguous';
                END IF;
                IF NEW.sequence = 1 AND (
                    NEW.action <> 'INVESTIGATION_CREATED'
                    OR NOT EXISTS (
                        SELECT 1 FROM financial_investigations i
                        WHERE i.id = NEW.investigation_id
                          AND i.tenant_id = NEW.tenant_id
                          AND i.created_by_user_id = NEW.actor_user_id
                    )
                ) THEN
                    RAISE EXCEPTION 'first investigation event must be the creator activity';
                END IF;
                IF NEW.sequence > 1 AND NEW.action <> 'FINDING_DISPOSITION_CHANGED' THEN
                    RAISE EXCEPTION 'unsupported investigation activity action';
                END IF;
                RETURN NEW;
            END; $fn$;
            CREATE TRIGGER financial_investigation_events_insert_guard
            BEFORE INSERT ON financial_investigation_events
            FOR EACH ROW EXECUTE FUNCTION fraudlens_guard_financial_investigation_event_insert();

            CREATE OR REPLACE FUNCTION fraudlens_financial_investigation_events_immutable()
            RETURNS trigger LANGUAGE plpgsql AS $fn$
            BEGIN
                RAISE EXCEPTION 'financial investigation activity is append-only';
            END; $fn$;
            CREATE TRIGGER financial_investigation_events_immutable
            BEFORE UPDATE OR DELETE ON financial_investigation_events
            FOR EACH ROW EXECUTE FUNCTION fraudlens_financial_investigation_events_immutable();
        """))
        tenant_predicate = "tenant_id = NULLIF(current_setting('fraudlens.tenant_id', true), '')::integer"
        tables = (
            "financial_investigations",
            "financial_investigation_findings",
            "financial_investigation_events",
        )
        for table in tables:
            connection.execute(text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
            connection.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))
            connection.execute(text(f"DROP POLICY IF EXISTS fraudlens_tenant_scope ON {table}"))
            connection.execute(
                text(
                    f"CREATE POLICY fraudlens_tenant_scope ON {table} "
                    f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
                )
            )
    elif connection.dialect.name == "sqlite":
        statements = [
            """
            CREATE TRIGGER financial_investigations_identity_guard
            BEFORE UPDATE ON financial_investigations
            WHEN NEW.id IS NOT OLD.id
              OR NEW.tenant_id IS NOT OLD.tenant_id
              OR NEW.created_by_user_id IS NOT OLD.created_by_user_id
              OR NEW.source_filename IS NOT OLD.source_filename
              OR NEW.report_version IS NOT OLD.report_version
              OR NEW.dataset_fingerprint_sha256 IS NOT OLD.dataset_fingerprint_sha256
              OR NEW.transaction_count IS NOT OLD.transaction_count
              OR NEW.finding_count IS NOT OLD.finding_count
              OR NEW.report IS NOT OLD.report
              OR NEW.created_at IS NOT OLD.created_at
              OR NEW.status NOT IN ('OPEN', 'IN_REVIEW', 'ESCALATED', 'CLOSED')
            BEGIN SELECT RAISE(ABORT, 'financial investigation evidence is immutable'); END
            """,
            """
            CREATE TRIGGER financial_investigations_chain_head_guard
            BEFORE UPDATE OF last_event_hash ON financial_investigations
            WHEN NEW.last_event_hash IS NOT OLD.last_event_hash
             AND NOT EXISTS (
                SELECT 1 FROM financial_investigation_events e
                WHERE e.investigation_id = OLD.id
                  AND e.tenant_id = OLD.tenant_id
                  AND e.previous_hash = OLD.last_event_hash
                  AND e.event_hash = NEW.last_event_hash
             )
            BEGIN SELECT RAISE(ABORT, 'investigation chain head requires a matching event'); END
            """,
            """
            CREATE TRIGGER financial_investigations_no_delete
            BEFORE DELETE ON financial_investigations
            BEGIN SELECT RAISE(ABORT, 'financial investigation records are retained'); END
            """,
            """
            CREATE TRIGGER financial_investigation_findings_parent_guard
            BEFORE INSERT ON financial_investigation_findings
            WHEN NOT EXISTS (
                SELECT 1 FROM financial_investigations i
                WHERE i.id = NEW.investigation_id AND i.tenant_id = NEW.tenant_id
            )
             OR NEW.status <> 'UNREVIEWED'
             OR NEW.reviewed_by_user_id IS NOT NULL
             OR NEW.reviewed_at IS NOT NULL
             OR NEW.review_rationale IS NOT NULL
            BEGIN SELECT RAISE(ABORT, 'finding must belong to the same tenant investigation and start unreviewed'); END
            """,
            """
            CREATE TRIGGER financial_investigation_findings_identity_guard
            BEFORE UPDATE ON financial_investigation_findings
            WHEN NEW.id IS NOT OLD.id
              OR NEW.investigation_id IS NOT OLD.investigation_id
              OR NEW.tenant_id IS NOT OLD.tenant_id
              OR NEW.finding_key IS NOT OLD.finding_key
              OR NEW.code IS NOT OLD.code
              OR NEW.category IS NOT OLD.category
              OR NEW.severity IS NOT OLD.severity
              OR NEW.subject_type IS NOT OLD.subject_type
              OR NEW.subject_ref IS NOT OLD.subject_ref
              OR NEW.description IS NOT OLD.description
              OR NEW.transaction_refs IS NOT OLD.transaction_refs
              OR NEW.evidence IS NOT OLD.evidence
              OR NEW.priority_score IS NOT OLD.priority_score
              OR NEW.priority_band IS NOT OLD.priority_band
              OR NEW.created_at IS NOT OLD.created_at
              OR NEW.status NOT IN ('UNREVIEWED', 'IN_REVIEW', 'NEEDS_MORE_INFO', 'ESCALATED', 'SUPPORTED_PATTERN', 'NOT_SUPPORTED')
              OR (OLD.status IN ('SUPPORTED_PATTERN', 'NOT_SUPPORTED') AND (
                  NEW.status IS NOT OLD.status
                  OR NEW.review_rationale IS NOT OLD.review_rationale
                  OR NEW.reviewed_by_user_id IS NOT OLD.reviewed_by_user_id
                  OR NEW.reviewed_at IS NOT OLD.reviewed_at
              ))
              OR NEW.reviewed_by_user_id IS NULL
              OR NEW.reviewed_at IS NULL
              OR length(trim(coalesce(NEW.review_rationale, ''))) < 10
              OR (NEW.reviewed_by_user_id IS NOT NULL AND NOT EXISTS (
                  SELECT 1 FROM users u
                  WHERE u.id = NEW.reviewed_by_user_id AND u.tenant_id = NEW.tenant_id
              ))
              OR NOT EXISTS (
                  SELECT 1 FROM financial_investigation_events e
                  WHERE e.investigation_id = OLD.investigation_id
                    AND e.tenant_id = OLD.tenant_id
                    AND e.action = 'FINDING_DISPOSITION_CHANGED'
                    AND e.actor_user_id = NEW.reviewed_by_user_id
                    AND json_extract(e.details, '$.finding_key') = NEW.finding_key
                    AND json_extract(e.details, '$.status') = NEW.status
                    AND json_extract(e.details, '$.rationale') = NEW.review_rationale
              )
              OR (NEW.status IN ('SUPPORTED_PATTERN', 'NOT_SUPPORTED') AND (
                  length(trim(coalesce(NEW.review_rationale, ''))) < 20
                  OR NOT EXISTS (
                      SELECT 1 FROM users u
                      WHERE u.id = NEW.reviewed_by_user_id
                        AND u.tenant_id = NEW.tenant_id
                        AND u.role IN ('senior_investigator', 'security_admin')
                  )
              ))
            BEGIN SELECT RAISE(ABORT, 'finding evidence is immutable and final review requires rationale'); END
            """,
            """
            CREATE TRIGGER financial_investigation_findings_no_delete
            BEFORE DELETE ON financial_investigation_findings
            BEGIN SELECT RAISE(ABORT, 'financial investigation findings are retained'); END
            """,
            """
            CREATE TRIGGER financial_investigation_events_insert_guard
            BEFORE INSERT ON financial_investigation_events
            WHEN NOT EXISTS (
                SELECT 1 FROM financial_investigations i
                WHERE i.id = NEW.investigation_id
                  AND i.tenant_id = NEW.tenant_id
                  AND i.last_event_hash = NEW.previous_hash
            )
             OR (NEW.actor_user_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM users u
                WHERE u.id = NEW.actor_user_id AND u.tenant_id = NEW.tenant_id
             ))
             OR NEW.sequence <> (
                SELECT coalesce(max(e.sequence), 0) + 1
                FROM financial_investigation_events e
                WHERE e.investigation_id = NEW.investigation_id
             )
             OR (NEW.sequence = 1 AND (
                NEW.action <> 'INVESTIGATION_CREATED'
                OR NOT EXISTS (
                    SELECT 1 FROM financial_investigations i
                    WHERE i.id = NEW.investigation_id
                      AND i.tenant_id = NEW.tenant_id
                      AND i.created_by_user_id = NEW.actor_user_id
                )
             ))
             OR (NEW.sequence > 1 AND NEW.action <> 'FINDING_DISPOSITION_CHANGED')
            BEGIN SELECT RAISE(ABORT, 'investigation activity must append to the tenant hash chain'); END
            """,
            """
            CREATE TRIGGER financial_investigation_events_no_update
            BEFORE UPDATE ON financial_investigation_events
            BEGIN SELECT RAISE(ABORT, 'financial investigation activity is append-only'); END
            """,
            """
            CREATE TRIGGER financial_investigation_events_no_delete
            BEFORE DELETE ON financial_investigation_events
            BEGIN SELECT RAISE(ABORT, 'financial investigation activity is append-only'); END
            """,
        ]
        for statement in statements:
            connection.execute(text(statement))
    else:
        raise RuntimeError(f"Unsupported migration dialect: {connection.dialect.name}")


def downgrade() -> None:
    raise RuntimeError(
        "Financial investigation reports and review history are audit evidence. "
        "Use a forward migration or a verified restore instead of deleting them."
    )
