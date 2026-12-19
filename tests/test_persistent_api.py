from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from api.database import Base, get_db
from api.index import app


def target_payload(name="QA Sportsbook"):
    return {
        "name": name,
        "url": "https://qa.example.test",
        "environment": "qa",
        "authorisation_reference": "SEC-APPROVED-77",
        "scope_hosts": ["qa.example.test"],
        "excluded_paths": ["/logout"],
    }


def register_user(client, email):
    response = client.post("/api/auth/register", json={
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": "Security Analyst",
        "workspace_name": "Workspace " + email.split("@")[0],
    })
    assert response.status_code == 201
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_workspace_v2_targets_are_persistent_and_scoped(authenticated_db_client):
    client = authenticated_db_client
    owner_a = register_user(client, "owner-a@example.test")
    owner_b = register_user(client, "owner-b@example.test")

    created = client.post("/api/v2/targets", json=target_payload(), headers=owner_a)
    assert created.status_code == 201
    target_id = created.json()["id"]

    own_targets = client.get("/api/v2/targets", headers=owner_a)
    other_targets = client.get("/api/v2/targets", headers=owner_b)
    assert own_targets.status_code == 200
    assert [item["id"] for item in own_targets.json()] == [target_id]
    assert other_targets.status_code == 200
    assert other_targets.json() == []

    foreign_assessment = client.post(
        "/api/v2/assessments",
        json={"target_id": target_id, "mode": "passive", "module": "sportsbook"},
        headers=owner_b,
    )
    assert foreign_assessment.status_code == 404


def test_v2_source_review_persists_findings_and_audit(authenticated_db_client):
    client = authenticated_db_client
    owner = register_user(client, "source-owner@example.test")
    target = client.post("/api/v2/targets", json=target_payload(), headers=owner)
    assert target.status_code == 201

    review = client.post("/api/v2/reviews/source", headers=owner, json={
        "target_id": target.json()["id"],
        "module": "wallet",
        "filename": "wallet_repository.py",
        "source": 'cursor.execute(f"SELECT balance FROM wallets WHERE id = {wallet_id}")',
    })
    assert review.status_code == 201
    assert review.json()["findings_count"] == 1

    findings = client.get("/api/v2/findings?module=wallet", headers=owner)
    assert findings.status_code == 200
    assert findings.json()["total"] == 1
    finding = findings.json()["items"][0]

    changed = client.patch(
        "/api/v2/findings/" + finding["id"],
        headers=owner,
        json={"status": "confirmed"},
    )
    assert changed.status_code == 200
    assert changed.json()["status"] == "confirmed"

    audit = client.get("/api/v2/audit", headers=owner)
    assert audit.status_code == 200
    actions = [event["action"] for event in audit.json()]
    assert "target_registered" in actions
    assert "source_review_completed" in actions
    assert "finding_status_changed:open_to_confirmed" in actions


def test_v2_routes_require_authentication(authenticated_db_client):
    client = authenticated_db_client
    assert client.get("/api/v2/targets").status_code == 401
    assert client.get("/api/v2/findings").status_code == 401
    assert client.get("/api/v2/audit").status_code == 401


def test_v2_viewer_cannot_create_target(authenticated_db_client):
    from sqlalchemy import select
    from api.database import WorkspaceMember

    client = authenticated_db_client
    owner = register_user(client, "role-owner@example.test")
    me = client.get("/api/auth/me", headers=owner).json()
    # Change the membership role directly as a fixture/admin operation.
    db_factory = client.app.dependency_overrides[get_db]
    generator = db_factory()
    db = next(generator)
    try:
        membership = db.scalar(select(WorkspaceMember).where(
            WorkspaceMember.user_id == me["user"]["id"],
            WorkspaceMember.workspace_id == me["workspace_id"],
        ))
        membership.role = "viewer"
        db.commit()
    finally:
        try:
            next(generator)
        except StopIteration:
            pass
    denied = client.post("/api/v2/targets", json=target_payload(), headers=owner)
    assert denied.status_code == 403
