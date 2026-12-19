from api.database import Assessment, get_db


def register(client, email):
    response = client.post("/api/auth/register", json={
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": "Assessment Owner",
        "workspace_name": "Assessment Workspace",
    })
    assert response.status_code == 201
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def create_target(client, headers):
    response = client.post("/api/v2/targets", headers=headers, json={
        "name": "QA sportsbook",
        "url": "https://qa.example.test",
        "environment": "qa",
        "authorisation_reference": "SEC-APPROVED-77",
        "scope_hosts": ["qa.example.test"],
        "excluded_paths": ["/logout"],
    })
    assert response.status_code == 201
    return response.json()["id"]


def test_assessment_can_be_listed_viewed_and_cancelled(authenticated_db_client):
    client = authenticated_db_client
    headers = register(client, "assessment-owner@example.test")
    target_id = create_target(client, headers)

    created = client.post("/api/v2/assessments", headers=headers, json={
        "target_id": target_id, "mode": "passive", "module": "sportsbook",
    })
    assert created.status_code == 202
    assessment_id = created.json()["id"]
    assert created.json()["status"] == "queued"

    listed = client.get("/api/v2/assessments?status=queued", headers=headers)
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["items"][0]["id"] == assessment_id

    detail = client.get("/api/v2/assessments/" + assessment_id, headers=headers)
    assert detail.status_code == 200
    assert detail.json()["status"] == "queued"

    cancelled = client.post("/api/v2/assessments/" + assessment_id + "/cancel", headers=headers)
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"

    from api.database import WorkerJob
    generator = client.app.dependency_overrides[get_db]()
    db = next(generator)
    try:
        job = db.query(WorkerJob).filter_by(assessment_id=assessment_id).one()
        assert job.status == "cancelled"
    finally:
        try:
            next(generator)
        except StopIteration:
            pass

    repeated = client.post("/api/v2/assessments/" + assessment_id + "/cancel", headers=headers)
    assert repeated.status_code == 409

    audit = client.get("/api/v2/audit?action=assessment_cancelled", headers=headers)
    assert audit.status_code == 200
    assert any(event["action"] == "assessment_cancelled" for event in audit.json())


def test_assessment_isolation_between_workspaces(authenticated_db_client):
    client = authenticated_db_client
    owner_a = register(client, "assessment-a@example.test")
    owner_b = register(client, "assessment-b@example.test")
    target_id = create_target(client, owner_a)
    created = client.post("/api/v2/assessments", headers=owner_a, json={
        "target_id": target_id, "mode": "passive", "module": "wallet",
    })
    assessment_id = created.json()["id"]

    assert client.get("/api/v2/assessments/" + assessment_id, headers=owner_b).status_code == 404
    assert client.post("/api/v2/assessments/" + assessment_id + "/cancel", headers=owner_b).status_code == 404
    assert client.get("/api/v2/assessments", headers=owner_b).json()["total"] == 0


def test_assessment_endpoints_require_authentication(authenticated_db_client):
    client = authenticated_db_client
    assert client.get("/api/v2/assessments").status_code == 401
    assert client.get("/api/v2/assessments/" + "00000000-0000-0000-0000-000000000000").status_code == 401
