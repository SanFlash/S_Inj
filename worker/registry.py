"""Worker heartbeat persistence."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from api.database import WorkerInstance


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def heartbeat(db: Session, *, worker_id: str, version: str = "0.1.0", last_job_id: str | None = None) -> WorkerInstance:
    identity = worker_id.strip()
    if not identity or len(identity) > 120:
        raise ValueError("worker_id must contain 1-120 characters")
    worker = db.get(WorkerInstance, identity)
    now = utcnow()
    if worker is None:
        worker = WorkerInstance(
            worker_id=identity,
            status="online",
            version=version[:40],
            started_at=now,
            last_seen_at=now,
            last_job_id=last_job_id,
        )
        db.add(worker)
    else:
        worker.status = "online"
        worker.version = version[:40]
        worker.last_seen_at = now
        if last_job_id:
            worker.last_job_id = last_job_id
    db.flush()
    return worker


def mark_offline(db: Session, *, worker_id: str) -> bool:
    worker = db.get(WorkerInstance, worker_id)
    if worker is None:
        return False
    worker.status = "offline"
    worker.last_seen_at = utcnow()
    db.flush()
    return True
