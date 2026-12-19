def _analytics_workspace(client, email):
    registration = client.post('/api/auth/register', json={
        'email': email,
        'password': 'Strong-Password-2026!',
        'display_name': 'Finding History User',
        'workspace_name': 'Finding History Workspace',
    })
    return {'Authorization': 'Bearer ' + registration.json()['access_token']}


def _finding_for(client, headers):
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "History QA", "url": "https://history.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-HISTORY",
        "scope_hosts": ["history.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "backoffice",
        "filename": "queries.py",
        "source": 'cursor.execute(f"SELECT * FROM users WHERE id={user_id}")',
    })
    assert review.status_code == 201
    return review.json()["findings"][0]["id"]


def test_finding_history_records_creation_and_status_transition(authenticated_db_client):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "finding-history@example.test")
    finding_id = _finding_for(client, headers)

    initial = client.get(f"/api/v2/findings/{finding_id}/history", headers=headers)
    assert initial.status_code == 200
    assert initial.json()["total"] == 1
    assert initial.json()["items"][0]["event_type"] == "created"
    assert initial.json()["items"][0]["new_status"] == "open"

    changed = client.patch(f"/api/v2/findings/{finding_id}", headers=headers, json={
        "status": "confirmed", "note": "Reviewed source and confirmed unsafe interpolation."
    })
    assert changed.status_code == 200
    assert changed.json()["status"] == "confirmed"

    history = client.get(f"/api/v2/findings/{finding_id}/history", headers=headers)
    assert history.status_code == 200
    assert history.json()["total"] == 2
    transition = history.json()["items"][1]
    assert transition["event_type"] == "status_changed"
    assert transition["previous_status"] == "open"
    assert transition["new_status"] == "confirmed"
    assert transition["note"] == "Reviewed source and confirmed unsafe interpolation."

    # Re-submitting the current status is idempotent and does not add noise.
    same = client.patch(f"/api/v2/findings/{finding_id}", headers=headers, json={"status": "confirmed"})
    assert same.status_code == 200
    assert client.get(f"/api/v2/findings/{finding_id}/history", headers=headers).json()["total"] == 2


def test_finding_history_is_workspace_scoped(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _analytics_workspace(client, "finding-history-a@example.test")
    headers_b = _analytics_workspace(client, "finding-history-b@example.test")
    finding_id = _finding_for(client, headers_a)
    response = client.get(f"/api/v2/findings/{finding_id}/history", headers=headers_b)
    assert response.status_code == 404


def test_finding_history_requires_authentication(authenticated_db_client):
    response = authenticated_db_client.get("/api/v2/findings/not-a-real-id/history")
    assert response.status_code == 401
