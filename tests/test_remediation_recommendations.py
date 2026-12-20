def _recommendation_headers(client, email):
    response = client.post("/api/auth/register", json={
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": "Remediation User",
        "workspace_name": "Remediation Workspace",
    })
    assert response.status_code == 201
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_remediation_recommendations_include_sql_parameterisation_guidance(authenticated_db_client):
    client = authenticated_db_client
    headers = _recommendation_headers(client, "remediation-owner@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Wallet QA", "url": "https://remediation-wallet.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-REMEDIATION",
        "scope_hosts": ["remediation-wallet.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "wallet",
        "filename": "wallet_queries.py",
        "source": 'cursor.execute(f"SELECT * FROM wallets WHERE id={wallet_id}")',
    })
    assert review.status_code == 201

    response = client.get("/api/v2/analytics/remediation-recommendations", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["active_sqli_findings_considered"] == 1
    item = body["recommendations"][0]
    assert item["cwe"] == "CWE-89"
    assert "parameterised query" in " ".join(item["recommended_fix"])
    assert "python_dbapi" in item["secure_examples"]
    assert "verification_checklist" in item
    assert item["remediation_status"] == "not_planned"


def test_remediation_recommendations_are_workspace_scoped_and_read_only(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _recommendation_headers(client, "remediation-a@example.test")
    headers_b = _recommendation_headers(client, "remediation-b@example.test")
    target = client.post("/api/v2/targets", headers=headers_a, json={
        "name": "Private Wallet", "url": "https://private-remediation.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-PRIVATE-REMEDIATION",
        "scope_hosts": ["private-remediation.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers_a, json={
        "target_id": target.json()["id"], "module": "wallet",
        "filename": "wallet.py",
        "source": 'cursor.execute(f"SELECT * FROM wallets WHERE id={wallet_id}")',
    })
    assert review.status_code == 201

    own = client.get("/api/v2/analytics/remediation-recommendations", headers=headers_a)
    other = client.get("/api/v2/analytics/remediation-recommendations", headers=headers_b)
    unauthenticated = client.get("/api/v2/analytics/remediation-recommendations")
    assert own.status_code == 200 and own.json()["active_sqli_findings_considered"] == 1
    assert other.status_code == 200 and other.json()["active_sqli_findings_considered"] == 0
    assert unauthenticated.status_code == 401
    finding_id = own.json()["recommendations"][0]["finding_id"]
    plan = client.get(f"/api/v2/findings/{finding_id}/remediation", headers=headers_a)
    assert plan.status_code == 200 and plan.json()["status"] == "not_planned"
