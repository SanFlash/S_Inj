"""Add workspace-scoped finding lifecycle history."""
from alembic import op
import sqlalchemy as sa

revision = "0007_finding_events"
down_revision = "0006_worker_instances"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "finding_events",
        sa.Column("id", sa.Uuid(as_uuid=False), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(as_uuid=False), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("finding_id", sa.Uuid(as_uuid=False), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(as_uuid=False), sa.ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("previous_status", sa.String(20), nullable=True),
        sa.Column("new_status", sa.String(20), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("event_type IN ('created','status_changed','note_added')", name="ck_finding_event_type"),
        sa.CheckConstraint("new_status IN ('open','confirmed','false_positive','resolved')", name="ck_finding_event_new_status"),
        sa.CheckConstraint("previous_status IS NULL OR previous_status IN ('open','confirmed','false_positive','resolved')", name="ck_finding_event_previous_status"),
    )
    op.create_index("ix_finding_events_workspace_id", "finding_events", ["workspace_id"])
    op.create_index("ix_finding_events_finding_id", "finding_events", ["finding_id"])
    op.create_index("ix_finding_events_workspace_finding_created", "finding_events", ["workspace_id", "finding_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_finding_events_workspace_finding_created", table_name="finding_events")
    op.drop_index("ix_finding_events_finding_id", table_name="finding_events")
    op.drop_index("ix_finding_events_workspace_id", table_name="finding_events")
    op.drop_table("finding_events")
