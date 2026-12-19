def _analytics_workspace(client, email):
    registration = client.post("/api/auth/register", json={
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": "Analytics User",
        "workspace_name": "Analytics Workspace",
    })
    return {"Authorization": "Bearer " + registration.json()["access_token"]}


def test_analytics_overview_reports_workspace_metrics(authenticated_db_client):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "analytics-owner@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Sportsbook QA", "url": "https://sportsbook.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-ANALYTICS",
        "scope_hosts": ["sportsbook.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201

    review = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"],
        "module": "sportsbook",
        "filename": "queries.py",
        "source": 'cursor.execute(f"SELECT * FROM bets WHERE id={bet_id}")',
    })
    assert review.status_code == 201
    assert review.json()["findings_count"] == 1

    response = client.get("/api/v2/analytics/overview", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["workspace"]["targets"] == 1
    assert body["workspace"]["assessments_total"] == 1
    assert body["workspace"]["source_reviews_total"] == 1
    assert body["findings"]["total"] == 1
    assert body["findings"]["active_total"] == 1
    assert body["findings"]["by_severity"]["high"] == 1
    assert body["findings"]["by_module"]["sportsbook"] == 1
    assert body["prioritisation"]["risk_points"] == 10.0
    assert "not CVSS" in body["prioritisation"]["warning"]


def test_analytics_overview_is_workspace_scoped(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _analytics_workspace(client, "analytics-a@example.test")
    headers_b = _analytics_workspace(client, "analytics-b@example.test")
    target = client.post("/api/v2/targets", headers=headers_a, json={
        "name": "Wallet QA", "url": "https://wallet.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-A",
        "scope_hosts": ["wallet.example.test"], "excluded_paths": [],
    })
    client.post("/api/v2/reviews/source", headers=headers_a, json={
        "target_id": target.json()["id"], "module": "wallet",
        "filename": "wallet.py",
        "source": 'cursor.execute(f"SELECT balance FROM wallet WHERE id={wallet_id}")',
    })
    response = client.get("/api/v2/analytics/overview", headers=headers_b)
    assert response.status_code == 200
    assert response.json()["workspace"]["targets"] == 0
    assert response.json()["findings"]["total"] == 0
    assert response.json()["prioritisation"]["risk_points"] == 0.0


def test_analytics_overview_requires_authentication(authenticated_db_client):
    assert authenticated_db_client.get("/api/v2/analytics/overview").status_code == 401
