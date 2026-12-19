from api.database import Assessment, WorkerJob
from worker.runtime import process_passive_preflight
from worker.queue import enqueue_job


def test_api_assessment_creates_passive_preflight_job(authenticated_db_client):
    from tests.test_assessment_lifecycle import register, create_target

    client = authenticated_db_client
    headers = register(client, "worker-integration@example.test")
    target_id = create_target(client, headers)
    created = client.post("/api/v2/assessments", headers=headers, json={
        "target_id": target_id, "mode": "passive", "module": "sportsbook",
    })
    assert created.status_code == 202
    assessment_id = created.json()["id"]

    generator = client.app.dependency_overrides[
        __import__("api.database", fromlist=["get_db"]).get_db
    ]()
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


def test_preflight_rejects_target_outside_stored_scope(queue_db):
    db, workspace_id, assessment_id = queue_db
    target = db.query(__import__("api.database", fromlist=["Target"]).Target).one()
    target.scope_hosts = ["other.example.test"]
    db.commit()
    job = enqueue_job(
        db, workspace_id=workspace_id, assessment_id=assessment_id,
        job_type="passive_preflight",
    )
    db.commit()
    with pytest.raises(ValueError, match="approved scope"):
        process_passive_preflight(db, job)
