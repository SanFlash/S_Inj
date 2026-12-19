def make_headers(client, email):
    result = client.post("/api/auth/register", json={
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": "Remediation User",
        "workspace_name": "Remediation Workspace",
    })
    return {"Authorization": "Bearer " + result.json()["access_token"]}


def make_finding(client, headers, suffix=""):
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Remediation QA" + suffix, "url": "https://remediation" + suffix + ".example.test",
        "environment": "qa", "authorisation_reference": "AUTH-REMEDIATION" + suffix,
        "scope_hosts": ["remediation" + suffix + ".example.test"], "excluded_paths": [],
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


def test_remediation_sla_analytics_counts_current_state(authenticated_db_client):
    from datetime import date, timedelta

    client = authenticated_db_client
    headers = make_headers(client, "remediation-sla@example.test")
    today = date.today()
    finding_ids = [make_finding(client, headers, suffix=f"-{index}") for index in range(4)]
    plans = [
        {"status": "in_progress", "due_date": (today - timedelta(days=1)).isoformat()},
        {"status": "planned", "due_date": (today + timedelta(days=3)).isoformat()},
        {"status": "verified", "due_date": (today - timedelta(days=2)).isoformat()},
        {"status": "submitted", "due_date": None},
    ]
    for finding_id, plan in zip(finding_ids, plans):
        response = client.put(f"/api/v2/findings/{finding_id}/remediation", headers=headers, json=plan)
        assert response.status_code == 200

    result = client.get("/api/v2/analytics/remediation", headers=headers)
    assert result.status_code == 200
    data = result.json()
    assert data["plans_total"] == 4
    assert data["active_plans"] == 3
    assert data["overdue_active"] == 1
    assert data["due_within_7_days_active"] == 1
    assert data["unassigned_active"] == 3
    assert data["by_status"]["verified"] == 1
    assert data["decision_rate_percent"] == 25.0
    assert "historical time-in-status" in data["limitations"]


def test_remediation_sla_analytics_is_workspace_scoped(authenticated_db_client):
    client = authenticated_db_client
    headers_a = make_headers(client, "remediation-sla-a@example.test")
    headers_b = make_headers(client, "remediation-sla-b@example.test")
    finding_id = make_finding(client, headers_a)
    client.put(f"/api/v2/findings/{finding_id}/remediation", headers=headers_a, json={
        "status": "in_progress",
    })
    data = client.get("/api/v2/analytics/remediation", headers=headers_b)
    assert data.status_code == 200
    assert data.json()["plans_total"] == 0
    assert client.get("/api/v2/analytics/remediation").status_code == 401


def test_analytics_trends_counts_workspace_record_creation(authenticated_db_client):
    client = authenticated_db_client
    headers = make_headers(client, "analytics-trends@example.test")
    make_finding(client, headers, suffix="-trend-a")
    make_finding(client, headers, suffix="-trend-b")
    response = client.get("/api/v2/analytics/trends?days=30", headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert data["window_days"] == 30
    assert data["totals"]["assessments_created"] == 2
    assert data["totals"]["findings_created"] == 2
    assert len(data["weekly"]) >= 4
    assert sum(x["assessments_created"] for x in data["weekly"]) == 2
    assert sum(x["findings_created"] for x in data["weekly"]) == 2
    assert data["assessments_current_status"]["completed"] == 2
    assert "current snapshots" in data["limitations"]


def test_analytics_trends_is_workspace_scoped_and_validates_window(authenticated_db_client):
    client = authenticated_db_client
    headers_a = make_headers(client, "analytics-trends-a@example.test")
    headers_b = make_headers(client, "analytics-trends-b@example.test")
    make_finding(client, headers_a, suffix="-private-trend")
    other = client.get("/api/v2/analytics/trends?days=90", headers=headers_b)
    assert other.status_code == 200
    assert other.json()["totals"] == {"assessments_created": 0, "findings_created": 0}
    assert client.get("/api/v2/analytics/trends?days=365", headers=headers_b).status_code == 422
    assert client.get("/api/v2/analytics/trends").status_code == 401
