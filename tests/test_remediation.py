def make_headers(client, email):
    result = client.post("/api/auth/register", json={
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": "Remediation User",
        "workspace_name": "Remediation Workspace",
    })
    return {"Authorization": "Bearer " + result.json()["access_token"]}


def make_finding(client, headers):
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Remediation QA", "url": "https://remediation.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-REMEDIATION",
        "scope_hosts": ["remediation.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "payments",
        "filename": "payment.py",
        "source": 'cursor.execute(f"SELECT * FROM payments WHERE id={payment_id}")',
    })
    assert review.status_code == 201
    return review.json()["findings"][0]["id"]


def test_remediation_plan_can_be_created_and_verified(authenticated_db_client):
    client = authenticated_db_client
    headers = make_headers(client, "remediation-owner@example.test")
    finding_id = make_finding(client, headers)
    response = client.put(f"/api/v2/findings/{finding_id}/remediation", headers=headers, json={
        "due_date": "2027-01-15", "status": "in_progress",
        "notes": "Use bound parameters and review the patch.",
    })
    assert response.status_code == 200
    assert response.json()["due_date"] == "2027-01-15"
    assert response.json()["status"] == "in_progress"
    verified = client.put(f"/api/v2/findings/{finding_id}/remediation", headers=headers, json={
        "due_date": "2027-01-15", "status": "verified",
        "notes": "QA reviewer inspected the change.",
    })
    assert verified.status_code == 200
    assert verified.json()["status"] == "verified"
    finding = client.get("/api/v2/findings", headers=headers).json()["items"][0]
    assert finding["status"] == "open"


def test_remediation_cannot_be_read_from_another_workspace(authenticated_db_client):
    client = authenticated_db_client
    headers_a = make_headers(client, "remediation-a@example.test")
    headers_b = make_headers(client, "remediation-b@example.test")
    finding_id = make_finding(client, headers_a)
    response = client.get(f"/api/v2/findings/{finding_id}/remediation", headers=headers_b)
    assert response.status_code == 404
    assert client.get(f"/api/v2/findings/{finding_id}/remediation").status_code == 401
