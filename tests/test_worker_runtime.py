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


def test_preflight_rejects_target_outside_stored_scope(queue_db):
    db, workspace_id, assessment_id = queue_db
    target = db.query(Target).one()
    target.scope_hosts = ["other.example.test"]
    db.commit()
    job = enqueue_job(
        db, workspace_id=workspace_id, assessment_id=assessment_id,
        job_type="passive_preflight",
    )
    db.commit()
    with pytest.raises(ValueError, match="approved scope"):
        process_passive_preflight(db, job)
