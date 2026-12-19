"""Add append-only finding remediation history."""
from alembic import op
import sqlalchemy as sa

revision = "0009_finding_remediation_events"
down_revision = "0008_finding_remediations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "finding_remediation_events",
        sa.Column("id", sa.Uuid(as_uuid=False), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(as_uuid=False), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("finding_id", sa.Uuid(as_uuid=False), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(as_uuid=False), sa.ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("previous_values", sa.JSON(), nullable=True),
        sa.Column("new_values", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("event_type IN ('created','updated')", name="ck_remediation_event_type"),
    )
    op.create_index("ix_finding_remediation_events_workspace_id", "finding_remediation_events", ["workspace_id"])
    op.create_index("ix_finding_remediation_events_finding_id", "finding_remediation_events", ["finding_id"])
    op.create_index("ix_remediation_events_workspace_finding_created", "finding_remediation_events", ["workspace_id", "finding_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_remediation_events_workspace_finding_created", table_name="finding_remediation_events")
    op.drop_index("ix_finding_remediation_events_finding_id", table_name="finding_remediation_events")
    op.drop_index("ix_finding_remediation_events_workspace_id", table_name="finding_remediation_events")
    op.drop_table("finding_remediation_events")
