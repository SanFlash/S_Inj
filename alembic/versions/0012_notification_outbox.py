"""Add notification preferences and delivery outbox."""
from alembic import op
import sqlalchemy as sa

revision = "0012_notification_outbox"
down_revision = "0011_security_alerts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "notification_preferences",
        sa.Column("id", sa.Uuid(as_uuid=False), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(as_uuid=False), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("minimum_severity", sa.String(16), nullable=False, server_default="high"),
        sa.Column("email_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("email_recipient", sa.String(320), nullable=True),
        sa.Column("slack_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("updated_by_user_id", sa.Uuid(as_uuid=False), sa.ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "notification_deliveries",
        sa.Column("id", sa.Uuid(as_uuid=False), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(as_uuid=False), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("alert_id", sa.Uuid(as_uuid=False), sa.ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("channel", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="queued"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_error", sa.String(500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("alert_id", "channel", name="uq_notification_delivery_alert_channel"),
    )
    op.create_index("ix_notification_deliveries_workspace_id", "notification_deliveries", ["workspace_id"])
    op.create_index("ix_notification_delivery_workspace_status", "notification_deliveries", ["workspace_id", "status"])


def downgrade() -> None:
    op.drop_index("ix_notification_delivery_workspace_status", table_name="notification_deliveries")
    op.drop_index("ix_notification_deliveries_workspace_id", table_name="notification_deliveries")
    op.drop_table("notification_deliveries")
    op.drop_table("notification_preferences")
