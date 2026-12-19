import uuid

from api.database import WorkerInstance, WorkerJob, get_db
from worker.registry import heartbeat, mark_offline


def test_worker_registry_heartbeat_and_offline(authenticated_db_client):
    client = authenticated_db_client
    registration = client.post("/api/auth/register", json={
        "email": "worker-registry@example.test",
        "password": "Strong-Password-2026!",
        "display_name": "Worker Registry",
        "workspace_name": "Registry Workspace",
    })
    generator = client.app.dependency_overrides[get_db]()
    db = next(generator)
    try:
        first = heartbeat(db, worker_id="monitor-test", version="test-1")
        db.commit()
        assert first.status == "online"
        heartbeat(db, worker_id="monitor-test", version="test-2", last_job_id="job-123")
        db.commit()
        assert first.version == "test-2"
        assert first.last_job_id == "job-123"
        assert mark_offline(db, worker_id="monitor-test") is True
        db.commit()
        assert first.status == "offline"
    finally:
        try:
            next(generator)
        except StopIteration:
            pass


def test_worker_health_endpoint_is_workspace_scoped(authenticated_db_client):
    client = authenticated_db_client
    registration = client.post("/api/auth/register", json={
        "email": "worker-health@example.test",
        "password": "Strong-Password-2026!",
        "display_name": "Worker Health",
        "workspace_name": "Health Workspace",
    })
    headers = {"Authorization": "Bearer " + registration.json()["access_token"]}
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "QA target", "url": "https://qa.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-HEALTH",
        "scope_hosts": ["qa.example.test"], "excluded_paths": [],
    })
    assessment = client.post("/api/v2/assessments", headers=headers, json={
        "target_id": target.json()["id"], "mode": "passive", "module": "wallet",
    })
    assert assessment.status_code == 202

    response = client.get("/api/v2/worker/health", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["workspace_queue"]["queued"] == 1
    assert body["workspace_queue"]["running"] == 0
    assert len(body["recent_jobs"]) == 1
    assert body["recent_jobs"][0]["assessment_id"] == assessment.json()["id"]
    assert "worker_id" not in body["worker_fleet"]


def test_worker_health_requires_authentication(authenticated_db_client):
    assert authenticated_db_client.get("/api/v2/worker/health").status_code == 401
