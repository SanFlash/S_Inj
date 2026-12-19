"""One-shot passive assessment preflight worker.

This worker validates stored authorisation/scope metadata only. It does not resolve
DNS, connect to targets, crawl pages, submit requests, or execute SQL.
"""
from __future__ import annotations

import argparse
import os
import socket
import time
from datetime import datetime, timezone

from sqlalchemy import select

from api.database import Assessment, Target, WorkerJob, get_session_factory
from worker.queue import claim_next_job, complete_job, fail_job
from worker.registry import heartbeat, mark_offline


def process_passive_preflight(db, job: WorkerJob) -> None:
    assessment = db.scalar(select(Assessment).where(
        Assessment.id == job.assessment_id,
        Assessment.workspace_id == job.workspace_id,
    ))
    if assessment is None:
        raise ValueError("Assessment record is missing or outside the job workspace")
    if assessment.status == "cancelled":
        raise ValueError("Assessment was cancelled before worker processing")

    target = db.scalar(select(Target).where(
        Target.id == assessment.target_id,
        Target.workspace_id == assessment.workspace_id,
    ))
    if target is None:
        raise ValueError("Target record is missing or outside the assessment workspace")
    if not target.authorisation_reference.strip():
        raise ValueError("Authorisation reference is missing")
    if not target.hostname or target.hostname not in (target.scope_hosts or []):
        raise ValueError("Target hostname is not explicitly included in its approved scope")
    if assessment.mode not in {"passive", "source_review"}:
        raise ValueError("Unsupported assessment mode")

    # This status means metadata preflight completed, not that a vulnerability scan ran.
    assessment.status = "completed"


def run_once(*, worker_id: str | None = None, lease_seconds: int = 60) -> dict:
    factory = get_session_factory()
    if factory is None:
        raise RuntimeError("DATABASE_URL is not configured")
    identity = worker_id or os.getenv("WORKER_ID") or socket.gethostname()
    db = factory()
    try:
        heartbeat(db, worker_id=identity, version="0.1.0")
        job = claim_next_job(db, worker_id=identity, lease_seconds=lease_seconds)
        if job is None:
            db.commit()
            return {"status": "idle"}
        job_id, token, job_type = job.id, job.lease_token, job.job_type
        heartbeat(db, worker_id=identity, version="0.1.0", last_job_id=job_id)
        db.commit()

        try:
            if job_type != "passive_preflight":
                raise ValueError("Worker does not implement this job type")
            process_passive_preflight(db, job)
            complete_job(db, job_id=job_id, lease_token=token)
            db.commit()
            return {"status": "completed", "job_id": job_id, "task": job_type}
        except Exception as exc:
            db.rollback()
            current = db.get(WorkerJob, job_id)
            if current and current.status == "running" and current.lease_token == token:
                try:
                    assessment = db.get(Assessment, current.assessment_id)
                    failed = fail_job(db, job_id=job_id, lease_token=token, error=str(exc))
                    if failed.status == "failed" and assessment:
                        assessment.status = "failed"
                    db.commit()
                except Exception:
                    db.rollback()
            return {"status": "error", "job_id": job_id, "error": str(exc)[:300]}
    finally:
        db.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SQLGuard AI passive preflight worker")
    parser.add_argument("--once", action="store_true", help="Claim and process at most one job, then exit")
    parser.add_argument("--poll-seconds", type=float, default=3.0)
    parser.add_argument("--worker-id", default=None)
    args = parser.parse_args()
    if not 0.5 <= args.poll_seconds <= 60:
        parser.error("--poll-seconds must be between 0.5 and 60")
    identity = args.worker_id or os.getenv("WORKER_ID") or socket.gethostname()
    try:
        while True:
            result = run_once(worker_id=identity)
            print(result, flush=True)
            if args.once:
                break
            if result["status"] == "idle":
                time.sleep(args.poll_seconds)
    except KeyboardInterrupt:
        print({"status": "stopping"}, flush=True)
    finally:
        factory = get_session_factory()
        if factory is not None:
            db = factory()
            try:
                mark_offline(db, worker_id=identity)
                db.commit()
            finally:
                db.close()


if __name__ == "__main__":
    main()
