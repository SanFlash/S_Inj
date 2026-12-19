import pytest
from api.database import Assessment, Target, WorkerJob, get_db
from worker.runtime import process_passive_preflight
from worker.queue import enqueue_job


def test_api_assessment_creates_passive_preflight_job(authenticated_db_client):
    client = authenticated_db_client
    registration = client.post("/api/auth/register", json={"email": "worker-integration@example.test", "password": "Strong-Password-2026!", "display_name": "Worker Integration", "workspace_name": "Worker Test Workspace"})
    assert registration.status_code == 201
    headers = {"Authorization": "Bearer " + registration.json()["access_token"]}
    target_response = client.post("/api/v2/targets", headers=headers, json={"name": "QA target", "url": "https://qa.example.test", "environment": "qa", "authorisation_reference": "AUTH-WORKER-TEST", "scope_hosts": ["qa.example.test"], "excluded_paths": []})
    assert target_response.status_code == 201
    target_id = target_response.json()["id"]
    created = client.post("/api/v2/assessments", headers=headers, json={
        "target_id": target_id, "mode": "passive", "module": "sportsbook",
    })
    assert created.status_code == 202
    assessment_id = created.json()["id"]

    generator = client.app.dependency_overrides[get_db]()
    db = next(generator)
    try:
        job = db.query(WorkerJob).filter_by(assessment_id=assessment_id).one()
        assessment = db.get(Assessment, assessment_id)
        assert job.job_type == "passive_preflight"
        assert job.status == "queued"
        process_passive_preflight(db, job)
        db.commit()
        assert assessment.status == "completed"
        # The worker only validated stored scope and authorisation metadata.
        assert job.status == "queued"
    finally:
        try:
            next(generator)
        except StopIteration:
            pass


def test_preflight_rejects_target_outside_stored_scope():
    import uuid
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from api.database import AppUser, Base, Workspace

    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine, expire_on_commit=False)()
    user_id, workspace_id, target_id, assessment_id = [str(uuid.uuid4()) for _ in range(4)]
    try:
        db.add(AppUser(id=user_id, email="scope-worker@example.test", password_hash="unused", display_name="Scope Worker"))
        db.add(Workspace(id=workspace_id, name="Scope Workspace", created_by=user_id))
        target = Target(
            id=target_id, workspace_id=workspace_id, name="QA target",
            base_url="https://qa.example.test", hostname="qa.example.test",
            environment="qa", authorisation_reference="AUTH-SCOPE-TEST",
            scope_hosts=["other.example.test"], excluded_paths=[], created_by=user_id,
        )
        assessment = Assessment(
            id=assessment_id, workspace_id=workspace_id, target_id=target_id,
            requested_by=user_id, mode="passive", module="general", status="queued",
        )
        db.add_all([target, assessment])
        db.commit()
        job = enqueue_job(
            db, workspace_id=workspace_id, assessment_id=assessment_id,
            job_type="passive_preflight",
        )
        db.commit()
        with pytest.raises(ValueError, match="approved scope"):
            process_passive_preflight(db, job)
    finally:
        db.close()
        Base.metadata.drop_all(engine)
        engine.dispose()
