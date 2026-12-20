def _analysis_headers(client, email):
    response = client.post("/api/auth/register", json={
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": "Analysis User",
        "workspace_name": "Analysis Workspace",
    })
    assert response.status_code == 201
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_source_review_detects_user_input_to_sql_sink_across_lines(authenticated_db_client):
    client = authenticated_db_client
    headers = _analysis_headers(client, "analysis-owner@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Analysis QA", "url": "https://analysis-qa.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-ANALYSIS",
        "scope_hosts": ["analysis-qa.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    source = """user_id = request.args.get("id")
query = "SELECT * FROM users WHERE id = " + user_id
cursor.execute(
    query
)
"""
    response = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "player_management",
        "filename": "multi_line_query.py", "source": source,
    })
    assert response.status_code == 201
    rules = {item["rule_id"] for item in response.json()["findings"]}
    assert "SG-SQL-004" in rules
    assert response.json()["findings_count"] >= 1


def test_multiline_dynamic_query_pattern_is_reported_for_review(authenticated_db_client):
    client = authenticated_db_client
    headers = _analysis_headers(client, "analysis-multiline@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Multiline QA", "url": "https://multiline-qa.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-MULTILINE",
        "scope_hosts": ["multiline-qa.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    source = """cursor.execute(
    "SELECT * FROM users WHERE name = '" + user_name
)
"""
    response = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "wallet",
        "filename": "multiline.py", "source": source,
    })
    assert response.status_code == 201
    assert "SG-SQL-005" in {item["rule_id"] for item in response.json()["findings"]}


def test_parameterised_query_does_not_trigger_new_source_to_sink_rule(authenticated_db_client):
    client = authenticated_db_client
    headers = _analysis_headers(client, "analysis-safe@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Safe QA", "url": "https://safe-analysis.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-SAFE-ANALYSIS",
        "scope_hosts": ["safe-analysis.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    source = """user_id = request.args.get("id")
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
"""
    response = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "player_management",
        "filename": "safe_query.py", "source": source,
    })
    assert response.status_code == 201
    assert "SG-SQL-004" not in {item["rule_id"] for item in response.json()["findings"]}
