"""Add workspace-scoped targets, assessments, findings and audit events."""
from alembic import op
import sqlalchemy as sa

revision = "0002_workspace_records"
down_revision = "0001_identity_workspace"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "targets",
        sa.Column("id", sa.Uuid(as_uuid=False), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(as_uuid=False), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("base_url", sa.String(2048), nullable=False),
        sa.Column("hostname", sa.String(253), nullable=False),
        sa.Column("environment", sa.String(20), nullable=False),
        sa.Column("authorisation_reference", sa.String(200), nullable=False),
        sa.Column("scope_hosts", sa.JSON(), nullable=False),
        sa.Column("excluded_paths", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.Uuid(as_uuid=False), sa.ForeignKey("app_users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("workspace_id", "hostname", "name", name="uq_target_workspace_hostname_name"),
    )
    op.create_index("ix_targets_workspace_id", "targets", ["workspace_id"])

    op.create_table(
        "assessments",
        sa.Column("id", sa.Uuid(as_uuid=False), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(as_uuid=False), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_id", sa.Uuid(as_uuid=False), sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("requested_by", sa.Uuid(as_uuid=False), sa.ForeignKey("app_users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("mode", sa.String(20), nullable=False),
        sa.Column("module", sa.String(32), nullable=False),
        sa.Column("status", sa.String(20), server_default="queued", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("mode IN ('passive','source_review')", name="ck_assessment_mode"),
        sa.CheckConstraint("status IN ('queued','running','completed','failed','cancelled')", name="ck_assessment_status"),
    )
    op.create_index("ix_assessments_workspace_id", "assessments", ["workspace_id"])

    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid(as_uuid=False), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(as_uuid=False), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("assessment_id", sa.Uuid(as_uuid=False), sa.ForeignKey("assessments.id", ondelete="SET NULL"), nullable=True),
        sa.Column("target_id", sa.Uuid(as_uuid=False), sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("rule_id", sa.String(32), nullable=False),
        sa.Column("title", sa.String(240), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("confidence", sa.String(16), nullable=False),
        sa.Column("category", sa.String(80), nullable=False),
        sa.Column("cwe", sa.String(32), nullable=False),
        sa.Column("module", sa.String(32), nullable=False),
        sa.Column("filename", sa.String(200), nullable=False),
        sa.Column("line", sa.Integer(), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("status", sa.String(20), server_default="open", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("severity IN ('info','low','medium','high','critical')", name="ck_finding_severity"),
        sa.CheckConstraint("confidence IN ('low','medium','high')", name="ck_finding_confidence"),
        sa.CheckConstraint("status IN ('open','confirmed','false_positive','resolved')", name="ck_finding_status"),
    )
    op.create_index("ix_findings_workspace_id", "findings", ["workspace_id"])
    op.create_index("ix_findings_target_id", "findings", ["target_id"])
    op.create_index("ix_findings_workspace_severity_status", "findings", ["workspace_id", "severity", "status"])

    op.create_table(
        "audit_events",
        sa.Column("id", sa.Uuid(as_uuid=False), primary_key=True),
        sa.Column("workspace_id", sa.Uuid(as_uuid=False), sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=True),
        sa.Column("actor_user_id", sa.Uuid(as_uuid=False), sa.ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("action", sa.String(120), nullable=False),
        sa.Column("resource_type", sa.String(40), nullable=True),
        sa.Column("resource_id", sa.Uuid(as_uuid=False), nullable=True),
        sa.Column("metadata_redacted", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_audit_events_workspace_id", "audit_events", ["workspace_id"])
    op.create_index("ix_audit_workspace_created", "audit_events", ["workspace_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_audit_workspace_created", table_name="audit_events")
    op.drop_index("ix_audit_events_workspace_id", table_name="audit_events")
    op.drop_table("audit_events")
    op.drop_index("ix_findings_workspace_severity_status", table_name="findings")
    op.drop_index("ix_findings_target_id", table_name="findings")
    op.drop_index("ix_findings_workspace_id", table_name="findings")
    op.drop_table("findings")
    op.drop_index("ix_assessments_workspace_id", table_name="assessments")
    op.drop_table("assessments")
    op.drop_index("ix_targets_workspace_id", table_name="targets")
    op.drop_table("targets")
