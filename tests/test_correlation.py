def _correlation_headers(client, email):
    response = client.post("/api/auth/register", json={
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": "Correlation User",
        "workspace_name": "Correlation Workspace",
    })
    assert response.status_code == 201
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_correlation_groups_matching_weaknesses_across_targets(authenticated_db_client):
    client = authenticated_db_client
    headers = _correlation_headers(client, "correlation-owner@example.test")
    targets = [
        ("Sportsbook QA", "correlation-sportsbook.example.test", "sportsbook"),
        ("Casino QA", "correlation-casino.example.test", "casino"),
    ]
    for name, host, module in targets:
        target = client.post("/api/v2/targets", headers=headers, json={
            "name": name, "url": "https://" + host, "environment": "qa",
            "authorisation_reference": "AUTH-CORRELATION-" + module,
            "scope_hosts": [host], "excluded_paths": [],
        })
        assert target.status_code == 201
        review = client.post("/api/v2/reviews/source", headers=headers, json={
            "target_id": target.json()["id"], "module": module,
            "filename": "queries.py",
            "source": 'cursor.execute(f"SELECT * FROM records WHERE id={record_id}")',
        })
        assert review.status_code == 201

    response = client.get("/api/v2/analytics/correlation", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["active_findings_considered"] >= 2
    assert body["cross_target_clusters"] >= 1
    cross_target = next(item for item in body["clusters"] if item["target_count"] >= 2)
    assert len(cross_target["targets"]) >= 2
    assert "not proof" in body["methodology"]


def test_correlation_is_workspace_scoped_and_requires_authentication(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _correlation_headers(client, "correlation-a@example.test")
    headers_b = _correlation_headers(client, "correlation-b@example.test")
    target = client.post("/api/v2/targets", headers=headers_a, json={
        "name": "Private Target", "url": "https://private-correlation.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-PRIVATE",
        "scope_hosts": ["private-correlation.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers_a, json={
        "target_id": target.json()["id"], "module": "wallet",
        "filename": "wallet.py",
        "source": 'cursor.execute(f"SELECT * FROM wallets WHERE id={wallet_id}")',
    })
    assert review.status_code == 201

    own = client.get("/api/v2/analytics/correlation", headers=headers_a)
    other = client.get("/api/v2/analytics/correlation", headers=headers_b)
    unauthenticated = client.get("/api/v2/analytics/correlation")
    assert own.status_code == 200 and own.json()["active_findings_considered"] >= 1
    assert other.status_code == 200 and other.json()["active_findings_considered"] == 0
    assert unauthenticated.status_code == 401
