"""Database foundation for SQLGuard AI."""
from __future__ import annotations

import os
from collections.abc import Generator
from functools import lru_cache

from fastapi import HTTPException

from sqlalchemy import Boolean, CheckConstraint, Date, DateTime, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint, Uuid, create_engine, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session


class Base(DeclarativeBase):
    pass


class AppUser(Base):
    __tablename__ = "app_users"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    token_version: Mapped[int] = mapped_column(default=0, nullable=False)
    failed_login_count: Mapped[int] = mapped_column(default=0, nullable=False)
    locked_until: Mapped[object | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class Workspace(Base):
    __tablename__ = "workspaces"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    created_by: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("app_users.id", ondelete="RESTRICT"), nullable=False)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class WorkspaceMember(Base):
    __tablename__ = "workspace_members"
    workspace_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("app_users.id", ondelete="CASCADE"), primary_key=True)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    __table_args__ = (
        UniqueConstraint("workspace_id", "user_id", name="uq_workspace_member"),
        CheckConstraint("role IN ('owner','admin','analyst','viewer')", name="ck_workspace_member_role"),
    )



class Target(Base):
    __tablename__ = "targets"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    base_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
    environment: Mapped[str] = mapped_column(String(20), nullable=False)
    authorisation_reference: Mapped[str] = mapped_column(String(200), nullable=False)
    scope_hosts: Mapped[list] = mapped_column(JSON, nullable=False)
    excluded_paths: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    created_by: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("app_users.id", ondelete="RESTRICT"), nullable=False)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
    __table_args__ = (UniqueConstraint("workspace_id", "hostname", "name", name="uq_target_workspace_hostname_name"),)


class Assessment(Base):
    __tablename__ = "assessments"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    target_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False)
    requested_by: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("app_users.id", ondelete="RESTRICT"), nullable=False)
    mode: Mapped[str] = mapped_column(String(20), nullable=False)
    module: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="queued")
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    __table_args__ = (
        CheckConstraint("mode IN ('passive','source_review')", name="ck_assessment_mode"),
        CheckConstraint("status IN ('queued','running','completed','failed','cancelled')", name="ck_assessment_status"),
    )


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    assessment_id: Mapped[str | None] = mapped_column(Uuid(as_uuid=False), ForeignKey("assessments.id", ondelete="SET NULL"), nullable=True)
    target_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    category: Mapped[str] = mapped_column(String(80), nullable=False)
    cwe: Mapped[str] = mapped_column(String(32), nullable=False)
    module: Mapped[str] = mapped_column(String(32), nullable=False)
    filename: Mapped[str] = mapped_column(String(200), nullable=False)
    line: Mapped[int] = mapped_column(nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[object | None] = mapped_column(DateTime(timezone=True), nullable=True)
    __table_args__ = (
        CheckConstraint("severity IN ('info','low','medium','high','critical')", name="ck_finding_severity"),
        CheckConstraint("confidence IN ('low','medium','high')", name="ck_finding_confidence"),
        CheckConstraint("status IN ('open','confirmed','false_positive','resolved')", name="ck_finding_status"),
        Index("ix_findings_workspace_severity_status", "workspace_id", "severity", "status"),
    )


class FindingEvent(Base):
    """Append-only finding lifecycle event scoped to the owning workspace."""
    __tablename__ = "finding_events"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_user_id: Mapped[str | None] = mapped_column(Uuid(as_uuid=False), ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    previous_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    new_status: Mapped[str] = mapped_column(String(20), nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    __table_args__ = (
        CheckConstraint("event_type IN ('created','status_changed','note_added')", name="ck_finding_event_type"),
        CheckConstraint("new_status IN ('open','confirmed','false_positive','resolved')", name="ck_finding_event_new_status"),
        CheckConstraint("previous_status IS NULL OR previous_status IN ('open','confirmed','false_positive','resolved')", name="ck_finding_event_previous_status"),
        Index("ix_finding_events_workspace_finding_created", "workspace_id", "finding_id", "created_at"),
    )


class FindingRemediation(Base):
    """Current remediation plan for one finding; verification is an explicit human action."""
    __tablename__ = "finding_remediations"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, unique=True)
    assigned_to_user_id: Mapped[str | None] = mapped_column(Uuid(as_uuid=False), ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True)
    due_date: Mapped[object | None] = mapped_column(Date(), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="planned")
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_by_user_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("app_users.id", ondelete="RESTRICT"), nullable=False)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
    __table_args__ = (
        CheckConstraint("status IN ('planned','in_progress','submitted','verified','rejected')", name="ck_finding_remediation_status"),
        Index("ix_finding_remediations_workspace_status_due", "workspace_id", "status", "due_date"),
    )


class FindingRemediationEvent(Base):
    """Append-only history of remediation plan changes."""
    __tablename__ = "finding_remediation_events"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_user_id: Mapped[str | None] = mapped_column(Uuid(as_uuid=False), ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    previous_values: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    new_values: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    __table_args__ = (
        CheckConstraint("event_type IN ('created','updated')", name="ck_remediation_event_type"),
        Index("ix_remediation_events_workspace_finding_created", "workspace_id", "finding_id", "created_at"),
    )


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    assessment_id: Mapped[str | None] = mapped_column(Uuid(as_uuid=False), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=True, index=True)
    finding_id: Mapped[str | None] = mapped_column(Uuid(as_uuid=False), ForeignKey("findings.id", ondelete="CASCADE"), nullable=True, index=True)
    created_by: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("app_users.id", ondelete="RESTRICT"), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    source_label: Mapped[str | None] = mapped_column(String(200), nullable=True)
    content_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    __table_args__ = (
        CheckConstraint("kind IN ('note','snippet','metadata')", name="ck_evidence_kind"),
        CheckConstraint("assessment_id IS NOT NULL OR finding_id IS NOT NULL", name="ck_evidence_parent"),
        Index("ix_evidence_workspace_created", "workspace_id", "created_at"),
    )


class WorkerJob(Base):
    """Persistent lease-based queue record; payloads are deliberately non-executable."""
    __tablename__ = "worker_jobs"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    assessment_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, unique=True)
    job_type: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="queued")
    attempt_count: Mapped[int] = mapped_column(default=0, nullable=False)
    max_attempts: Mapped[int] = mapped_column(default=3, nullable=False)
    available_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    lease_owner: Mapped[str | None] = mapped_column(String(120), nullable=True)
    lease_token: Mapped[str | None] = mapped_column(String(36), nullable=True)
    lease_expires_at: Mapped[object | None] = mapped_column(DateTime(timezone=True), nullable=True)
    heartbeat_at: Mapped[object | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[object | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[object | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
    __table_args__ = (
        CheckConstraint("job_type IN ('passive_preflight','source_review')", name="ck_worker_job_type"),
        CheckConstraint("status IN ('queued','running','completed','failed','cancelled')", name="ck_worker_job_status"),
        CheckConstraint("attempt_count >= 0 AND max_attempts BETWEEN 1 AND 10", name="ck_worker_job_attempts"),
        Index("ix_worker_jobs_claim", "status", "available_at", "lease_expires_at"),
        Index("ix_worker_jobs_workspace_created", "workspace_id", "created_at"),
    )


class WorkerInstance(Base):
    """Minimal operational heartbeat; worker identifiers are never exposed by workspace APIs."""
    __tablename__ = "worker_instances"
    worker_id: Mapped[str] = mapped_column(String(120), primary_key=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="online")
    version: Mapped[str] = mapped_column(String(40), nullable=False, default="unknown")
    started_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_job_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    __table_args__ = (
        CheckConstraint("status IN ('online','offline')", name="ck_worker_instance_status"),
        Index("ix_worker_instances_status_seen", "status", "last_seen_at"),
    )


class SecurityPostureSnapshot(Base):
    __tablename__ = "security_posture_snapshots"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    captured_by_user_id: Mapped[str | None] = mapped_column(Uuid(as_uuid=False), ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True)
    captured_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    metrics: Mapped[dict] = mapped_column(JSON, nullable=False)
    __table_args__ = (Index("ix_posture_snapshots_workspace_captured", "workspace_id", "captured_at"),)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    fingerprint: Mapped[str] = mapped_column(String(160), nullable=False)
    code: Mapped[str] = mapped_column(String(80), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    message: Mapped[str] = mapped_column(String(500), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    occurrences: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen_at: Mapped[object] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[object] = mapped_column(DateTime(timezone=True), nullable=False)
    acknowledged_by_user_id: Mapped[str | None] = mapped_column(Uuid(as_uuid=False), ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True)
    acknowledged_at: Mapped[object | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[object | None] = mapped_column(DateTime(timezone=True), nullable=True)
    __table_args__ = (
        UniqueConstraint("workspace_id", "fingerprint", name="uq_security_alert_workspace_fingerprint"),
        Index("ix_security_alert_workspace_status", "workspace_id", "status"),
    )


class NotificationPreference(Base):
    __tablename__ = "notification_preferences"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, unique=True)
    minimum_severity: Mapped[str] = mapped_column(String(16), nullable=False, default="high")
    email_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    email_recipient: Mapped[str | None] = mapped_column(String(320), nullable=True)
    slack_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_by_user_id: Mapped[str | None] = mapped_column(Uuid(as_uuid=False), ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True)
    updated_at: Mapped[object] = mapped_column(DateTime(timezone=True), nullable=False)


class NotificationDelivery(Base):
    __tablename__ = "notification_deliveries"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    alert_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False)
    channel: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    next_attempt_at: Mapped[object | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[object] = mapped_column(DateTime(timezone=True), nullable=False)
    sent_at: Mapped[object | None] = mapped_column(DateTime(timezone=True), nullable=True)
    __table_args__ = (
        UniqueConstraint("alert_id", "channel", name="uq_notification_delivery_alert_channel"),
        Index("ix_notification_delivery_workspace_status", "workspace_id", "status"),
    )


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True)
    workspace_id: Mapped[str | None] = mapped_column(Uuid(as_uuid=False), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=True, index=True)
    actor_user_id: Mapped[str | None] = mapped_column(Uuid(as_uuid=False), ForeignKey("app_users.id", ondelete="SET NULL"), nullable=True)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    resource_type: Mapped[str | None] = mapped_column(String(40), nullable=True)
    resource_id: Mapped[str | None] = mapped_column(Uuid(as_uuid=False), nullable=True)
    metadata_redacted: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    __table_args__ = (Index("ix_audit_workspace_created", "workspace_id", "created_at"),)

def normalise_database_url(url: str) -> str:
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def build_engine(url: str, *, echo: bool = False):
    if not url or not url.strip():
        raise ValueError("A database URL is required")
    options = {"pool_pre_ping": True, "echo": echo}
    if url.startswith("sqlite"):
        options["connect_args"] = {"check_same_thread": False}
    return create_engine(normalise_database_url(url), **options)


@lru_cache(maxsize=1)
def get_engine():
    # Temporary single-instance demo storage when no managed database is configured.
    # Vercel's /tmp filesystem is ephemeral and instance-local; do not use for production data.
    url = os.getenv("DATABASE_URL", "").strip()
    if not url and os.getenv("SQLGUARD_LOCAL_SQLITE", "").lower() in {"1", "true", "yes"}:
        url = "sqlite:////tmp/sqlguard-demo.sqlite3" if os.getenv("VERCEL") else "sqlite:///./sqlguard-local.sqlite3"
    return build_engine(url) if url else None


def get_session_factory():
    engine = get_engine()
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False) if engine else None


def get_db() -> Generator[Session, None, None]:
    factory = get_session_factory()
    if factory is None:
        raise HTTPException(503, "Database is not configured. Set DATABASE_URL in the deployment environment.")
    db = factory()
    try:
        yield db
    finally:
        db.close()
