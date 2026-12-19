"""Add finding remediation tracking."""
from alembic import op
import sqlalchemy as sa

revision = "0008_finding_remediations"
down_revision = "0007_finding_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "finding_remediations",
        sa.Column("id", sa.Uuid(as_uuid=False), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(as_uuid=False), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("finding_id", sa.Uuid(as_uuid=False), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("assigned_to_user_id", sa.Uuid(as_uuid=False), sa.ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="planned"),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("updated_by_user_id", sa.Uuid(as_uuid=False), sa.ForeignKey("app_users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("status IN ('planned','in_progress','submitted','verified','rejected')", name="ck_finding_remediation_status"),
    )
    op.create_index("ix_finding_remediations_workspace_id", "finding_remediations", ["workspace_id"])
    op.create_index("ix_finding_remediations_workspace_status_due", "finding_remediations", ["workspace_id", "status", "due_date"])


def downgrade() -> None:
    op.drop_index("ix_finding_remediations_workspace_status_due", table_name="finding_remediations")
    op.drop_index("ix_finding_remediations_workspace_id", table_name="finding_remediations")
    op.drop_table("finding_remediations")
