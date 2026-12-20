"""Add retry scheduling fields to notification deliveries."""
from alembic import op
import sqlalchemy as sa

revision = "0013_notification_retry"
down_revision = "0012_notification_outbox"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("notification_deliveries", sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="5"))
    op.add_column("notification_deliveries", sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("notification_deliveries", "next_attempt_at")
    op.drop_column("notification_deliveries", "max_attempts")
