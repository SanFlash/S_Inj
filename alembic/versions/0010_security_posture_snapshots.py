"""Add persistent workspace security posture snapshots."""
from alembic import op
import sqlalchemy as sa

revision = "0010_security_posture_snapshots"
down_revision = "0009_finding_remediation_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_posture_snapshots",
        sa.Column("id", sa.Uuid(as_uuid=False), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(as_uuid=False), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("captured_by_user_id", sa.Uuid(as_uuid=False), sa.ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("captured_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("metrics", sa.JSON(), nullable=False),
    )
    op.create_index("ix_security_posture_snapshots_workspace_id", "security_posture_snapshots", ["workspace_id"])
    op.create_index("ix_posture_snapshots_workspace_captured", "security_posture_snapshots", ["workspace_id", "captured_at"])


def downgrade() -> None:
    op.drop_index("ix_posture_snapshots_workspace_captured", table_name="security_posture_snapshots")
    op.drop_index("ix_security_posture_snapshots_workspace_id", table_name="security_posture_snapshots")
    op.drop_table("security_posture_snapshots")
