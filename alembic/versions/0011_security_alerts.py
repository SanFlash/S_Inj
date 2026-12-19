"""Add persistent security alerts and acknowledgement state."""
from alembic import op
import sqlalchemy as sa

revision = "0011_security_alerts"
down_revision = "0010_security_posture_snapshots"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_alerts",
        sa.Column("id", sa.Uuid(as_uuid=False), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(as_uuid=False), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("fingerprint", sa.String(160), nullable=False),
        sa.Column("code", sa.String(80), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("message", sa.String(500), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="open"),
        sa.Column("occurrences", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("acknowledged_by_user_id", sa.Uuid(as_uuid=False), sa.ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("workspace_id", "fingerprint", name="uq_security_alert_workspace_fingerprint"),
    )
    op.create_index("ix_security_alerts_workspace_id", "security_alerts", ["workspace_id"])
    op.create_index("ix_security_alert_workspace_status", "security_alerts", ["workspace_id", "status"])


def downgrade() -> None:
    op.drop_index("ix_security_alert_workspace_status", table_name="security_alerts")
    op.drop_index("ix_security_alerts_workspace_id", table_name="security_alerts")
    op.drop_table("security_alerts")
