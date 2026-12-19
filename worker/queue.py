"""Safe, database-backed worker queue primitives.

This module never performs network requests or executes SQL against target systems.
Only passive_preflight and source_review jobs can be claimed.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from api.database import WorkerJob

ALLOWED_JOB_TYPES = {"passive_preflight", "source_review"}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def enqueue_job(
    db: Session,
    *,
    workspace_id: str,
    assessment_id: str,
    job_type: str,
    max_attempts: int = 3,
) -> WorkerJob:
    if job_type not in ALLOWED_JOB_TYPES:
        raise ValueError("Unsupported worker job type")
    if not 1 <= max_attempts <= 10:
        raise ValueError("max_attempts must be between 1 and 10")
    job = WorkerJob(
        id=str(uuid.uuid4()),
        workspace_id=workspace_id,
        assessment_id=assessment_id,
        job_type=job_type,
        status="queued",
        attempt_count=0,
        max_attempts=max_attempts,
        available_at=utcnow(),
    )
    db.add(job)
    db.flush()
    return job


def claim_next_job(db: Session, *, worker_id: str, lease_seconds: int = 60) -> WorkerJob | None:
    if not worker_id or len(worker_id) > 120:
        raise ValueError("worker_id must contain 1-120 characters")
    if not 15 <= lease_seconds <= 300:
        raise ValueError("lease_seconds must be between 15 and 300")
    now = utcnow()
    eligible = or_(
        (WorkerJob.status == "queued") & (WorkerJob.available_at <= now),
        (WorkerJob.status == "running") & (WorkerJob.lease_expires_at <= now),
    )
    job = db.scalar(
        select(WorkerJob)
        .where(eligible, WorkerJob.attempt_count < WorkerJob.max_attempts)
        .order_by(WorkerJob.available_at, WorkerJob.created_at)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if job is None:
        # Exhausted jobs whose leases expired are terminal, not claimable.
        exhausted = db.scalars(select(WorkerJob).where(
            WorkerJob.status == "running",
            WorkerJob.lease_expires_at <= now,
            WorkerJob.attempt_count >= WorkerJob.max_attempts,
        )).all()
        for item in exhausted:
            item.status = "failed"
            item.finished_at = now
            item.last_error = "Worker lease expired after maximum attempts"
            item.lease_owner = item.lease_token = None
            item.lease_expires_at = None
        db.flush()
        return None
    job.status = "running"
    job.attempt_count += 1
    job.lease_owner = worker_id
    job.lease_token = str(uuid.uuid4())
    job.lease_expires_at = now + timedelta(seconds=lease_seconds)
    job.heartbeat_at = now
    job.started_at = job.started_at or now
    job.finished_at = None
    db.flush()
    return job


def _leased_job(db: Session, job_id: str, lease_token: str) -> WorkerJob:
    job = db.get(WorkerJob, job_id)
    if not job or job.status != "running" or not lease_token or job.lease_token != lease_token:
        raise ValueError("Job lease is missing, expired, or no longer owned by this worker")
    if job.lease_expires_at:
        expiry = job.lease_expires_at
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if expiry <= utcnow():
            raise ValueError("Job lease has expired")
    return job


def heartbeat_job(db: Session, *, job_id: str, lease_token: str, lease_seconds: int = 60) -> WorkerJob:
    if not 15 <= lease_seconds <= 300:
        raise ValueError("lease_seconds must be between 15 and 300")
    job = _leased_job(db, job_id, lease_token)
    now = utcnow()
    job.heartbeat_at = now
    job.lease_expires_at = now + timedelta(seconds=lease_seconds)
    db.flush()
    return job


def complete_job(db: Session, *, job_id: str, lease_token: str) -> WorkerJob:
    job = _leased_job(db, job_id, lease_token)
    job.status = "completed"
    job.finished_at = utcnow()
    job.lease_owner = job.lease_token = None
    job.lease_expires_at = None
    db.flush()
    return job


def fail_job(db: Session, *, job_id: str, lease_token: str, error: str) -> WorkerJob:
    job = _leased_job(db, job_id, lease_token)
    now = utcnow()
    job.last_error = (error or "Worker task failed")[:1000]
    job.lease_owner = job.lease_token = None
    job.lease_expires_at = None
    if job.attempt_count < job.max_attempts:
        job.status = "queued"
        job.available_at = now + timedelta(seconds=min(300, 2 ** job.attempt_count * 5))
    else:
        job.status = "failed"
        job.finished_at = now
    db.flush()
    return job


def cancel_queued_job(db: Session, *, job_id: str, workspace_id: str) -> bool:
    job = db.scalar(select(WorkerJob).where(
        WorkerJob.id == job_id,
        WorkerJob.workspace_id == workspace_id,
    ))
    if not job or job.status != "queued":
        return False
    job.status = "cancelled"
    job.finished_at = utcnow()
    db.flush()
    return True
