"""Add worker instance heartbeat registry."""
from alembic import op
import sqlalchemy as sa

revision = "0006_worker_instances"
down_revision = "0005_worker_jobs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "worker_instances",
        sa.Column("worker_id", sa.String(120), primary_key=True),
        sa.Column("status", sa.String(16), nullable=False, server_default="online"),
        sa.Column("version", sa.String(40), nullable=False, server_default="unknown"),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_job_id", sa.String(36), nullable=True),
        sa.CheckConstraint("status IN ('online','offline')", name="ck_worker_instance_status"),
    )
    op.create_index("ix_worker_instances_status_seen", "worker_instances", ["status", "last_seen_at"])


def downgrade() -> None:
    op.drop_index("ix_worker_instances_status_seen", table_name="worker_instances")
    op.drop_table("worker_instances")
