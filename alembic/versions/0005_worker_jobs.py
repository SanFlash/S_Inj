"""Add persistent lease-based worker queue records."""
from alembic import op
import sqlalchemy as sa

revision = "0005_worker_jobs"
down_revision = "0004_evidence_records"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "worker_jobs",
        sa.Column("id", sa.Uuid(as_uuid=False), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(as_uuid=False), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("assessment_id", sa.Uuid(as_uuid=False), sa.ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("job_type", sa.String(32), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="queued"),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("available_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("lease_owner", sa.String(120), nullable=True),
        sa.Column("lease_token", sa.String(36), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("job_type IN ('passive_preflight','source_review')", name="ck_worker_job_type"),
        sa.CheckConstraint("status IN ('queued','running','completed','failed','cancelled')", name="ck_worker_job_status"),
        sa.CheckConstraint("attempt_count >= 0 AND max_attempts BETWEEN 1 AND 10", name="ck_worker_job_attempts"),
    )
    op.create_index("ix_worker_jobs_workspace_id", "worker_jobs", ["workspace_id"])
    op.create_index("ix_worker_jobs_claim", "worker_jobs", ["status", "available_at", "lease_expires_at"])
    op.create_index("ix_worker_jobs_workspace_created", "worker_jobs", ["workspace_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_worker_jobs_workspace_created", table_name="worker_jobs")
    op.drop_index("ix_worker_jobs_claim", table_name="worker_jobs")
    op.drop_index("ix_worker_jobs_workspace_id", table_name="worker_jobs")
    op.drop_table("worker_jobs")
