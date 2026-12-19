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


def test_remediation_history_records_only_actual_changes(authenticated_db_client):
    client = authenticated_db_client
    headers = make_headers(client, "remediation-history@example.test")
    finding_id = make_finding(client, headers)
    payload = {"due_date": "2027-01-15", "status": "planned", "notes": "Initial plan"}
    first = client.put(f"/api/v2/findings/{finding_id}/remediation", headers=headers, json=payload)
    assert first.status_code == 200
    # An identical save must not create a duplicate history event.
    same = client.put(f"/api/v2/findings/{finding_id}/remediation", headers=headers, json=payload)
    assert same.status_code == 200
    changed = client.put(f"/api/v2/findings/{finding_id}/remediation", headers=headers, json={
        **payload, "status": "in_progress", "notes": "Work started",
    })
    assert changed.status_code == 200
    history = client.get(f"/api/v2/findings/{finding_id}/remediation/history", headers=headers)
    assert history.status_code == 200
    assert history.json()["total"] == 2
    assert [x["event_type"] for x in history.json()["items"]] == ["created", "updated"]
    assert history.json()["items"][1]["previous_values"]["status"] == "planned"
    assert history.json()["items"][1]["new_values"]["status"] == "in_progress"


def test_remediation_history_is_workspace_scoped(authenticated_db_client):
    client = authenticated_db_client
    headers_a = make_headers(client, "remediation-history-a@example.test")
    headers_b = make_headers(client, "remediation-history-b@example.test")
    finding_id = make_finding(client, headers_a)
    client.put(f"/api/v2/findings/{finding_id}/remediation", headers=headers_a, json={
        "status": "planned", "notes": "Workspace A plan",
    })
    hidden = client.get(f"/api/v2/findings/{finding_id}/remediation/history", headers=headers_b)
    assert hidden.status_code == 404
    assert client.get(f"/api/v2/findings/{finding_id}/remediation/history").status_code == 401
