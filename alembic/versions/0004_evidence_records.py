"""Add workspace-scoped redacted assessment evidence."""
from alembic import op
import sqlalchemy as sa

revision = "0004_evidence_records"
down_revision = "0003_auth_hardening"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "evidence_records",
        sa.Column("id", sa.Uuid(as_uuid=False), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(as_uuid=False), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("assessment_id", sa.Uuid(as_uuid=False), sa.ForeignKey("assessments.id", ondelete="CASCADE"), nullable=True),
        sa.Column("finding_id", sa.Uuid(as_uuid=False), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=True),
        sa.Column("created_by", sa.Uuid(as_uuid=False), sa.ForeignKey("app_users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("title", sa.String(160), nullable=False),
        sa.Column("source_label", sa.String(200), nullable=True),
        sa.Column("content_redacted", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("kind IN ('note','snippet','metadata')", name="ck_evidence_kind"),
        sa.CheckConstraint("assessment_id IS NOT NULL OR finding_id IS NOT NULL", name="ck_evidence_parent"),
    )
    op.create_index("ix_evidence_records_workspace_id", "evidence_records", ["workspace_id"])
    op.create_index("ix_evidence_records_assessment_id", "evidence_records", ["assessment_id"])
    op.create_index("ix_evidence_records_finding_id", "evidence_records", ["finding_id"])
    op.create_index("ix_evidence_workspace_created", "evidence_records", ["workspace_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_evidence_workspace_created", table_name="evidence_records")
    op.drop_index("ix_evidence_records_finding_id", table_name="evidence_records")
    op.drop_index("ix_evidence_records_assessment_id", table_name="evidence_records")
    op.drop_index("ix_evidence_records_workspace_id", table_name="evidence_records")
    op.drop_table("evidence_records")
