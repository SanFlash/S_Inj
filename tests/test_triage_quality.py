def _triage_headers(client, email):
    response = client.post("/api/auth/register", json={
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": "Triage User",
        "workspace_name": "Triage Workspace",
    })
    assert response.status_code == 201
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_triage_quality_is_authenticated_and_workspace_scoped(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _triage_headers(client, "triage-a@example.test")
    headers_b = _triage_headers(client, "triage-b@example.test")

    target = client.post("/api/v2/targets", headers=headers_a, json={
        "name": "Triage QA", "url": "https://triage.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-TRIAGE",
        "scope_hosts": ["triage.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers_a, json={
        "target_id": target.json()["id"], "module": "sportsbook",
        "filename": "queries.py",
        "source": 'cursor.execute(f"SELECT * FROM bets WHERE id={bet_id}")',
    })
    assert review.status_code == 201

    own = client.get("/api/v2/analytics/triage-quality", headers=headers_a)
    other = client.get("/api/v2/analytics/triage-quality", headers=headers_b)
    unauthenticated = client.get("/api/v2/analytics/triage-quality")

    assert own.status_code == 200
    assert own.json()["records_considered"] == 1
    assert own.json()["status_totals"]["open"] == 1
    assert own.json()["rule_module_disposition"][0]["module"] == "sportsbook"
    assert other.status_code == 200
    assert other.json()["records_considered"] == 0
    assert other.json()["low_confidence_active_total"] == 0
    assert unauthenticated.status_code == 401


def test_triage_quality_does_not_claim_historical_rate_is_probability(authenticated_db_client):
    client = authenticated_db_client
    headers = _triage_headers(client, "triage-method@example.test")
    response = client.get("/api/v2/analytics/triage-quality", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert "not model accuracy" in body["methodology"]
    assert "No finding status is changed" in body["limitations"]
