def _regression_headers(client, email):
    response = client.post("/api/auth/register", json={
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": "Regression User",
        "workspace_name": "Regression Workspace",
    })
    assert response.status_code == 201
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_source_review_regression_detects_reintroduced_pattern(authenticated_db_client):
    client = authenticated_db_client
    headers = _regression_headers(client, "regression-owner@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Regression QA", "url": "https://regression-qa.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-REGRESSION",
        "scope_hosts": ["regression-qa.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    target_id = target.json()["id"]
    unsafe = 'cursor.execute(f"SELECT * FROM users WHERE id={user_id}")'
    safe = 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))'
    for source in (unsafe, safe, unsafe):
        response = client.post("/api/v2/reviews/source", headers=headers, json={
            "target_id": target_id, "module": "player_management",
            "filename": "user_queries.py", "source": source,
        })
        assert response.status_code == 201

    result = client.get("/api/v2/analytics/regression", headers=headers)
    assert result.status_code == 200
    body = result.json()
    assert body["comparisons_total"] == 1
    assert body["regressions_detected"] == 1
    comparison = body["comparisons"][0]
    assert comparison["review_result"] == "regression_detected"
    assert comparison["newly_observed_patterns"][0]["rule_id"] == "SG-SQL-001"


def test_clean_source_review_is_recorded_and_workspace_scoped(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _regression_headers(client, "regression-a@example.test")
    headers_b = _regression_headers(client, "regression-b@example.test")
    target = client.post("/api/v2/targets", headers=headers_a, json={
        "name": "Clean QA", "url": "https://clean-regression.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-CLEAN-REGRESSION",
        "scope_hosts": ["clean-regression.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    clean = client.post("/api/v2/reviews/source", headers=headers_a, json={
        "target_id": target.json()["id"], "module": "wallet",
        "filename": "wallet.py", "source": 'cursor.execute("SELECT * FROM wallets WHERE id = ?", (wallet_id,))',
    })
    assert clean.status_code == 201 and clean.json()["findings_count"] == 0
    # A second clean review creates a comparable baseline even when no finding is present.
    second = client.post("/api/v2/reviews/source", headers=headers_a, json={
        "target_id": target.json()["id"], "module": "wallet",
        "filename": "wallet.py", "source": 'cursor.execute("SELECT * FROM wallets WHERE id = ?", (wallet_id,))',
    })
    assert second.status_code == 201
    own = client.get("/api/v2/analytics/regression", headers=headers_a)
    other = client.get("/api/v2/analytics/regression", headers=headers_b)
    unauthenticated = client.get("/api/v2/analytics/regression")
    assert own.status_code == 200 and own.json()["comparisons_total"] == 1
    assert own.json()["comparisons"][0]["review_result"] == "no_known_patterns_observed"
    assert other.status_code == 200 and other.json()["comparisons_total"] == 0
    assert unauthenticated.status_code == 401
