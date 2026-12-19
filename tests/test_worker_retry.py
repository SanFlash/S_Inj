from api.database import Assessment, WorkerJob, get_db


def _register_and_create_assessment(client, email):
    registration = client.post("/api/auth/register", json={
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": "Retry Admin",
        "workspace_name": "Retry Workspace",
    })
    headers = {"Authorization": "Bearer " + registration.json()["access_token"]}
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "QA target", "url": "https://qa.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-RETRY",
        "scope_hosts": ["qa.example.test"], "excluded_paths": [],
    })
    assessment = client.post("/api/v2/assessments", headers=headers, json={
        "target_id": target.json()["id"], "mode": "passive", "module": "general",
    })
    return headers, assessment.json()["id"]


def test_admin_can_manually_retry_failed_job(authenticated_db_client):
    client = authenticated_db_client
    headers, assessment_id = _register_and_create_assessment(client, "retry-admin@example.test")
    generator = client.app.dependency_overrides[get_db]()
    db = next(generator)
    try:
        job = db.query(WorkerJob).filter_by(assessment_id=assessment_id).one()
        assessment = db.get(Assessment, assessment_id)
        job.status = "failed"
        job.attempt_count = job.max_attempts
        job.last_error = "previous failure"
        assessment.status = "failed"
        job_id = job.id
        db.commit()
    finally:
        try:
            next(generator)
        except StopIteration:
            pass

    response = client.post(f"/api/v2/worker/jobs/{job_id}/retry", headers=headers)
    assert response.status_code == 200
    assert response.json()["status"] == "queued"
    assert response.json()["attempt_count"] == 0
    assert response.json()["assessment_id"] == assessment_id

    generator = client.app.dependency_overrides[get_db]()
    db = next(generator)
    try:
        job = db.get(WorkerJob, job_id)
        assessment = db.get(Assessment, assessment_id)
        assert job.status == "queued"
        assert assessment.status == "queued"
        assert job.last_error == "previous failure"
    finally:
        try:
            next(generator)
        except StopIteration:
            pass


def test_manual_retry_rejects_non_failed_job(authenticated_db_client):
    client = authenticated_db_client
    headers, assessment_id = _register_and_create_assessment(client, "retry-conflict@example.test")
    generator = client.app.dependency_overrides[get_db]()
    db = next(generator)
    try:
        job = db.query(WorkerJob).filter_by(assessment_id=assessment_id).one()
        job_id = job.id
        db.commit()
    finally:
        try:
            next(generator)
        except StopIteration:
            pass
    response = client.post(f"/api/v2/worker/jobs/{job_id}/retry", headers=headers)
    assert response.status_code == 409
