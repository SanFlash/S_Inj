import uuid
from datetime import timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from api.database import AppUser, Assessment, Base, Target, Workspace
from worker.queue import (
    claim_next_job, complete_job, enqueue_job, fail_job, heartbeat_job, utcnow,
)


@pytest.fixture
def queue_db():
    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    db = factory()
    user_id, workspace_id, target_id, assessment_id = [str(uuid.uuid4()) for _ in range(4)]
    db.add(AppUser(id=user_id, email="queue@example.test", password_hash="not-used", display_name="Queue Test"))
    db.add(Workspace(id=workspace_id, name="Queue Test", created_by=user_id))
    db.add(Target(
        id=target_id, workspace_id=workspace_id, name="QA Lab",
        base_url="https://lab.example.test", hostname="lab.example.test",
        environment="lab", authorisation_reference="AUTH-TEST",
        scope_hosts=["lab.example.test"], excluded_paths=[], created_by=user_id,
    ))
    db.add(Assessment(
        id=assessment_id, workspace_id=workspace_id, target_id=target_id,
        requested_by=user_id, mode="passive", module="general", status="queued",
    ))
    db.commit()
    yield db, workspace_id, assessment_id
    db.close()
    Base.metadata.drop_all(engine)
    engine.dispose()


def test_job_claim_heartbeat_and_complete(queue_db):
    db, workspace_id, assessment_id = queue_db
    job = enqueue_job(
        db, workspace_id=workspace_id, assessment_id=assessment_id,
        job_type="passive_preflight",
    )
    db.commit()

    claimed = claim_next_job(db, worker_id="worker-test", lease_seconds=30)
    db.commit()
    assert claimed.id == job.id
    assert claimed.status == "running"
    assert claimed.attempt_count == 1
    token = claimed.lease_token

    heartbeat_job(db, job_id=job.id, lease_token=token, lease_seconds=45)
    db.commit()
    completed = complete_job(db, job_id=job.id, lease_token=token)
    db.commit()
    assert completed.status == "completed"
    assert completed.lease_token is None
    assert claim_next_job(db, worker_id="worker-2") is None


def test_failed_job_is_requeued_then_terminal(queue_db):
    db, workspace_id, assessment_id = queue_db
    job = enqueue_job(
        db, workspace_id=workspace_id, assessment_id=assessment_id,
        job_type="source_review", max_attempts=2,
    )
    db.commit()

    claimed = claim_next_job(db, worker_id="worker-test")
    db.commit()
    failed = fail_job(db, job_id=job.id, lease_token=claimed.lease_token, error="temporary failure")
    # Make retry immediately eligible for deterministic testing.
    failed.available_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert failed.status == "queued"

    claimed_again = claim_next_job(db, worker_id="worker-test")
    db.commit()
    assert claimed_again.attempt_count == 2
    terminal = fail_job(db, job_id=job.id, lease_token=claimed_again.lease_token, error="still failing")
    db.commit()
    assert terminal.status == "failed"
    assert terminal.finished_at is not None


def test_stale_lease_token_cannot_complete_job(queue_db):
    db, workspace_id, assessment_id = queue_db
    job = enqueue_job(
        db, workspace_id=workspace_id, assessment_id=assessment_id,
        job_type="passive_preflight",
    )
    db.commit()
    claimed = claim_next_job(db, worker_id="worker-test")
    db.commit()
    with pytest.raises(ValueError, match="lease"):
        complete_job(db, job_id=job.id, lease_token="wrong-token")


def test_unsupported_job_type_is_rejected(queue_db):
    db, workspace_id, assessment_id = queue_db
    with pytest.raises(ValueError, match="Unsupported"):
        enqueue_job(
            db, workspace_id=workspace_id, assessment_id=assessment_id,
            job_type="active_sql_probe",
        )
