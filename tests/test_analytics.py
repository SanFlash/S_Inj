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
    assert body["prioritisation"]["risk_points"] == 7.0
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


def test_posture_analytics_ranks_targets_and_breaks_down_modules(authenticated_db_client):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "posture-owner@example.test")
    targets = []
    for name, host, module, source in [
        ("Casino QA", "casino-posture.example.test", "casino",
         'cursor.execute(f"SELECT * FROM games WHERE id={game_id}")'),
        ("Wallet QA", "wallet-posture.example.test", "wallet",
         'cursor.execute(f"SELECT * FROM wallets WHERE id={wallet_id}")'),
    ]:
        response = client.post("/api/v2/targets", headers=headers, json={
            "name": name, "url": "https://" + host, "environment": "qa",
            "authorisation_reference": "AUTH-POSTURE-" + module,
            "scope_hosts": [host], "excluded_paths": [],
        })
        assert response.status_code == 201
        targets.append(response.json()["id"])
        review = client.post("/api/v2/reviews/source", headers=headers, json={
            "target_id": response.json()["id"], "module": module,
            "filename": module + ".py", "source": source,
        })
        assert review.status_code == 201

    result = client.get("/api/v2/analytics/posture", headers=headers)
    assert result.status_code == 200
    body = result.json()
    assert body["targets_total"] == 2
    assert body["targets_with_active_findings"] == 2
    assert body["targets"][0]["name"] == "Casino QA"
    assert body["targets"][0]["risk_points"] == 7.0
    assert body["targets"][0]["modules"]["casino"]["active_findings"] == 1
    assert body["targets"][1]["modules"]["wallet"]["risk_points"] == 7.0
    assert "not CVSS" in body["limitations"]


def test_posture_analytics_is_workspace_scoped_and_includes_empty_targets(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _analytics_workspace(client, "posture-a@example.test")
    headers_b = _analytics_workspace(client, "posture-b@example.test")
    response = client.post("/api/v2/targets", headers=headers_a, json={
        "name": "Empty Target", "url": "https://empty-posture.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-EMPTY",
        "scope_hosts": ["empty-posture.example.test"], "excluded_paths": [],
    })
    assert response.status_code == 201
    own = client.get("/api/v2/analytics/posture", headers=headers_a)
    other = client.get("/api/v2/analytics/posture", headers=headers_b)
    assert own.status_code == 200
    assert own.json()["targets_total"] == 1
    assert own.json()["targets"][0]["findings_total"] == 0
    assert other.status_code == 200
    assert other.json()["targets_total"] == 0
    assert client.get("/api/v2/analytics/posture").status_code == 401


def test_recurrence_analytics_detects_same_rule_and_location_across_assessments(authenticated_db_client):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "recurrence-owner@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Sportsbook Recurrence QA",
        "url": "https://recurrence-sportsbook.example.test",
        "environment": "qa",
        "authorisation_reference": "AUTH-RECURRENCE",
        "scope_hosts": ["recurrence-sportsbook.example.test"],
        "excluded_paths": [],
    })
    assert target.status_code == 201
    target_id = target.json()["id"]
    source = 'cursor.execute(f"SELECT * FROM bets WHERE id={bet_id}")'
    for _ in range(2):
        review = client.post("/api/v2/reviews/source", headers=headers, json={
            "target_id": target_id,
            "module": "sportsbook",
            "filename": "queries.py",
            "source": source,
        })
        assert review.status_code == 201

    response = client.get("/api/v2/analytics/recurrence", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["records_considered"] == 2
    assert body["finding_fingerprints"] == 1
    assert body["recurring_fingerprints"] == 1
    finding = body["findings"][0]
    assert finding["recurrence"] == "recurring"
    assert finding["assessments_observed"] == 2
    assert finding["fingerprint"]["module"] == "sportsbook"
    assert finding["fingerprint"]["filename"] == "queries.py"
    assert finding["status_counts"]["open"] == 2


def test_recurrence_analytics_is_workspace_scoped_and_target_filter_works(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _analytics_workspace(client, "recurrence-a@example.test")
    headers_b = _analytics_workspace(client, "recurrence-b@example.test")
    target = client.post("/api/v2/targets", headers=headers_a, json={
        "name": "Private Recurrence Target",
        "url": "https://private-recurrence.example.test",
        "environment": "qa",
        "authorisation_reference": "AUTH-PRIVATE-RECURRENCE",
        "scope_hosts": ["private-recurrence.example.test"],
        "excluded_paths": [],
    })
    target_id = target.json()["id"]
    review = client.post("/api/v2/reviews/source", headers=headers_a, json={
        "target_id": target_id, "module": "wallet", "filename": "wallet.py",
        "source": 'cursor.execute(f"SELECT balance FROM wallet WHERE id={wallet_id}")',
    })
    assert review.status_code == 201
    own = client.get("/api/v2/analytics/recurrence?target_id=" + target_id, headers=headers_a)
    other = client.get("/api/v2/analytics/recurrence", headers=headers_b)
    assert own.status_code == 200
    assert own.json()["finding_fingerprints"] == 1
    assert other.status_code == 200
    assert other.json()["finding_fingerprints"] == 0
    assert client.get("/api/v2/analytics/recurrence").status_code == 401


def test_lifecycle_analytics_detects_resolved_finding_reopened(authenticated_db_client):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "lifecycle-owner@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Lifecycle QA", "url": "https://lifecycle-qa.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-LIFECYCLE",
        "scope_hosts": ["lifecycle-qa.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "wallet",
        "filename": "wallet_queries.py",
        "source": 'cursor.execute(f"SELECT balance FROM wallet WHERE id={wallet_id}")',
    })
    assert review.status_code == 201
    finding_id = review.json()["findings"][0]["id"]

    resolved = client.patch("/api/v2/findings/" + finding_id, headers=headers, json={
        "status": "resolved", "note": "Fix reviewed by QA",
    })
    assert resolved.status_code == 200
    reopened = client.patch("/api/v2/findings/" + finding_id, headers=headers, json={
        "status": "open", "note": "Issue observed again during regression",
    })
    assert reopened.status_code == 200

    response = client.get("/api/v2/analytics/lifecycle", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["resolution_transitions_recorded"] == 1
    assert body["reopened_after_resolution"] == 1
    assert body["reopened_findings"][0]["finding_id"] == finding_id
    assert body["reopened_findings"][0]["module"] == "wallet"
    assert "not proven fix time" in body["limitations"]


def test_lifecycle_analytics_is_workspace_scoped_and_requires_authentication(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _analytics_workspace(client, "lifecycle-a@example.test")
    headers_b = _analytics_workspace(client, "lifecycle-b@example.test")
    target = client.post("/api/v2/targets", headers=headers_a, json={
        "name": "Private Lifecycle QA", "url": "https://private-lifecycle.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-PRIVATE-LIFECYCLE",
        "scope_hosts": ["private-lifecycle.example.test"], "excluded_paths": [],
    })
    review = client.post("/api/v2/reviews/source", headers=headers_a, json={
        "target_id": target.json()["id"], "module": "casino",
        "filename": "casino.py",
        "source": 'cursor.execute(f"SELECT * FROM games WHERE id={game_id}")',
    })
    finding_id = review.json()["findings"][0]["id"]
    client.patch("/api/v2/findings/" + finding_id, headers=headers_a, json={
        "status": "resolved",
    })
    client.patch("/api/v2/findings/" + finding_id, headers=headers_a, json={
        "status": "confirmed",
    })
    own = client.get("/api/v2/analytics/lifecycle", headers=headers_a)
    other = client.get("/api/v2/analytics/lifecycle", headers=headers_b)
    assert own.status_code == 200
    assert own.json()["reopened_after_resolution"] == 1
    assert other.status_code == 200
    assert other.json()["finding_status_transitions"] == 0
    assert other.json()["reopened_after_resolution"] == 0
    assert client.get("/api/v2/analytics/lifecycle").status_code == 401


def test_remediation_effectiveness_and_executive_pdf_are_workspace_scoped(authenticated_db_client):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "effectiveness-owner@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Effectiveness QA", "url": "https://effectiveness-qa.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-EFFECTIVENESS",
        "scope_hosts": ["effectiveness-qa.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "payments",
        "filename": "payment_queries.py",
        "source": 'cursor.execute(f"SELECT * FROM payments WHERE id={payment_id}")',
    })
    assert review.status_code == 201
    finding_id = review.json()["findings"][0]["id"]
    resolved = client.patch("/api/v2/findings/" + finding_id, headers=headers, json={
        "status": "resolved", "note": "Reviewed remediation",
    })
    assert resolved.status_code == 200
    plan = client.put("/api/v2/findings/" + finding_id + "/remediation", headers=headers, json={
        "status": "verified", "notes": "Manual review completed",
    })
    assert plan.status_code == 200

    result = client.get("/api/v2/analytics/remediation-effectiveness", headers=headers)
    assert result.status_code == 200
    body = result.json()
    assert body["plans_total"] == 1
    assert body["verified_total"] == 1
    assert body["verified_with_resolved_finding"] == 1
    assert body["verified_with_active_finding"] == 0
    assert body["verified_and_resolved_share_percent"] == 100.0
    assert body["by_module"]["payments"]["linked_findings_resolved"] == 1
    assert "not proof of remediation effectiveness" in body["limitations"]

    json_report = client.get("/api/v2/analytics/executive-report?format=json", headers=headers)
    assert json_report.status_code == 200
    assert json_report.json()["remediation_effectiveness"]["verified_total"] == 1
    assert "advanced_intelligence" in json_report.json()
    csv_report = client.get("/api/v2/analytics/executive-report?format=csv", headers=headers)
    assert csv_report.status_code == 200
    assert csv_report.headers["content-type"].startswith("text/csv")
    assert "environment" in csv_report.text
    pdf_report = client.get("/api/v2/analytics/executive-report?format=pdf", headers=headers)
    assert pdf_report.status_code == 200
    assert pdf_report.headers["content-type"].startswith("application/pdf")
    assert pdf_report.content.startswith(b"%PDF")


def test_remediation_effectiveness_is_workspace_scoped_and_requires_authentication(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _analytics_workspace(client, "effectiveness-a@example.test")
    headers_b = _analytics_workspace(client, "effectiveness-b@example.test")
    target = client.post("/api/v2/targets", headers=headers_a, json={
        "name": "Private Effectiveness QA", "url": "https://private-effectiveness.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-PRIVATE-EFFECTIVENESS",
        "scope_hosts": ["private-effectiveness.example.test"], "excluded_paths": [],
    })
    review = client.post("/api/v2/reviews/source", headers=headers_a, json={
        "target_id": target.json()["id"], "module": "casino",
        "filename": "casino_queries.py",
        "source": 'cursor.execute(f"SELECT * FROM games WHERE id={game_id}")',
    })
    finding_id = review.json()["findings"][0]["id"]
    plan = client.put("/api/v2/findings/" + finding_id + "/remediation", headers=headers_a, json={
        "status": "planned", "notes": "Pending developer review",
    })
    assert plan.status_code == 200
    own = client.get("/api/v2/analytics/remediation-effectiveness", headers=headers_a)
    other = client.get("/api/v2/analytics/remediation-effectiveness", headers=headers_b)
    assert own.status_code == 200
    assert own.json()["plans_total"] == 1
    assert other.status_code == 200
    assert other.json()["plans_total"] == 0
    assert client.get("/api/v2/analytics/remediation-effectiveness").status_code == 401


def test_team_workload_analytics_counts_assigned_unassigned_and_overdue(authenticated_db_client):
    from datetime import date, timedelta

    client = authenticated_db_client
    headers = _analytics_workspace(client, "team-workload-owner@example.test")
    member = client.get("/api/v2/members", headers=headers)
    assert member.status_code == 200
    owner_id = member.json()[0]["user_id"]
    ids = []
    for index in range(2):
        target = client.post("/api/v2/targets", headers=headers, json={
            "name": f"Team Workload Target {index}",
            "url": f"https://team-workload-{index}.example.test",
            "environment": "qa", "authorisation_reference": f"AUTH-TEAM-{index}",
            "scope_hosts": [f"team-workload-{index}.example.test"], "excluded_paths": [],
        })
        review = client.post("/api/v2/reviews/source", headers=headers, json={
            "target_id": target.json()["id"], "module": "sportsbook",
            "filename": "bets.py",
            "source": 'cursor.execute(f"SELECT * FROM bets WHERE id={bet_id}")',
        })
        ids.append(review.json()["findings"][0]["id"])
    assigned = client.put("/api/v2/findings/" + ids[0] + "/remediation", headers=headers, json={
        "assigned_to_user_id": owner_id, "status": "in_progress",
        "due_date": (date.today() - timedelta(days=1)).isoformat(),
    })
    unassigned = client.put("/api/v2/findings/" + ids[1] + "/remediation", headers=headers, json={
        "status": "planned", "due_date": (date.today() + timedelta(days=3)).isoformat(),
    })
    assert assigned.status_code == 200
    assert unassigned.status_code == 200

    response = client.get("/api/v2/analytics/team-workload", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["members_total"] == 1
    assert body["plans_total"] == 2
    assert body["assigned_total"] == 1
    assert body["unassigned_total"] == 1
    assert body["active_total"] == 2
    assert body["overdue_total"] == 1
    assert body["due_within_7_days_total"] == 1
    owner = next(item for item in body["people"] if item["user_id"] == owner_id)
    assert owner["active"] == 1
    assert owner["overdue"] == 1
    assert body["limitations"].startswith("Workload counts reflect current")


def test_team_workload_analytics_is_workspace_scoped_and_requires_authentication(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _analytics_workspace(client, "team-workload-a@example.test")
    headers_b = _analytics_workspace(client, "team-workload-b@example.test")
    target = client.post("/api/v2/targets", headers=headers_a, json={
        "name": "Private Team Workload", "url": "https://private-team-workload.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-PRIVATE-TEAM",
        "scope_hosts": ["private-team-workload.example.test"], "excluded_paths": [],
    })
    review = client.post("/api/v2/reviews/source", headers=headers_a, json={
        "target_id": target.json()["id"], "module": "wallet",
        "filename": "wallet.py",
        "source": 'cursor.execute(f"SELECT * FROM wallet WHERE id={wallet_id}")',
    })
    client.put("/api/v2/findings/" + review.json()["findings"][0]["id"] + "/remediation",
               headers=headers_a, json={"status": "planned"})
    own = client.get("/api/v2/analytics/team-workload", headers=headers_a)
    other = client.get("/api/v2/analytics/team-workload", headers=headers_b)
    assert own.status_code == 200
    assert own.json()["plans_total"] == 1
    assert other.status_code == 200
    assert other.json()["plans_total"] == 0
    assert client.get("/api/v2/analytics/team-workload").status_code == 401


def test_governance_analytics_prioritises_overdue_and_unplanned_active_findings(authenticated_db_client):
    from datetime import date, timedelta

    client = authenticated_db_client
    headers = _analytics_workspace(client, "governance-owner@example.test")
    finding_ids = []
    for index in range(2):
        target = client.post("/api/v2/targets", headers=headers, json={
            "name": f"Governance Target {index}",
            "url": f"https://governance-{index}.example.test",
            "environment": "qa", "authorisation_reference": f"AUTH-GOV-{index}",
            "scope_hosts": [f"governance-{index}.example.test"], "excluded_paths": [],
        })
        review = client.post("/api/v2/reviews/source", headers=headers, json={
            "target_id": target.json()["id"], "module": "sportsbook",
            "filename": f"bets_{index}.py",
            "source": 'cursor.execute(f"SELECT * FROM bets WHERE id={bet_id}")',
        })
        finding_ids.append(review.json()["findings"][0]["id"])
    plan = client.put("/api/v2/findings/" + finding_ids[0] + "/remediation", headers=headers, json={
        "status": "in_progress", "due_date": (date.today() - timedelta(days=2)).isoformat(),
    })
    assert plan.status_code == 200

    response = client.get("/api/v2/analytics/governance", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["active_findings_total"] == 2
    assert body["summary"]["high_active"] == 2
    assert body["summary"]["overdue_active"] == 1
    assert body["summary"]["without_active_remediation"] == 1
    assert body["priority_queue"][0]["finding_id"] == finding_ids[0]
    assert body["priority_queue"][0]["overdue"] is True
    assert body["priority_queue"][0]["escalation_tier"] == "high"
    assert body["priority_model"]["additional_points"]["overdue"] == 35


def test_governance_analytics_is_workspace_scoped_and_requires_authentication(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _analytics_workspace(client, "governance-a@example.test")
    headers_b = _analytics_workspace(client, "governance-b@example.test")
    target = client.post("/api/v2/targets", headers=headers_a, json={
        "name": "Private Governance Target", "url": "https://private-governance.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-PRIVATE-GOV",
        "scope_hosts": ["private-governance.example.test"], "excluded_paths": [],
    })
    review = client.post("/api/v2/reviews/source", headers=headers_a, json={
        "target_id": target.json()["id"], "module": "wallet",
        "filename": "wallet.py",
        "source": 'cursor.execute(f"SELECT * FROM wallet WHERE id={wallet_id}")',
    })
    own = client.get("/api/v2/analytics/governance", headers=headers_a)
    other = client.get("/api/v2/analytics/governance", headers=headers_b)
    assert own.status_code == 200
    assert own.json()["active_findings_total"] == 1
    assert other.status_code == 200
    assert other.json()["active_findings_total"] == 0
    assert client.get("/api/v2/analytics/governance").status_code == 401


def test_security_posture_snapshot_captures_and_returns_historical_metrics(authenticated_db_client):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "posture-snapshot-owner@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Snapshot QA Target", "url": "https://snapshot-qa.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-SNAPSHOT",
        "scope_hosts": ["snapshot-qa.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "sportsbook",
        "filename": "snapshot_bets.py",
        "source": 'cursor.execute(f"SELECT * FROM bets WHERE id={bet_id}")',
    })
    assert review.status_code == 201

    created = client.post("/api/v2/analytics/snapshots", headers=headers)
    assert created.status_code == 201
    metrics = created.json()["metrics"]
    assert metrics["targets_total"] == 1
    assert metrics["findings_total"] == 1
    assert metrics["active_findings_total"] == 1
    assert metrics["active_by_severity"]["high"] == 1
    assert metrics["risk_points"] == 7.0

    resolved = client.patch("/api/v2/findings/" + review.json()["findings"][0]["id"], headers=headers, json={
        "status": "resolved", "note": "Reviewed fix",
    })
    assert resolved.status_code == 200
    second = client.post("/api/v2/analytics/snapshots", headers=headers)
    assert second.status_code == 201
    assert second.json()["metrics"]["active_findings_total"] == 0

    history = client.get("/api/v2/analytics/snapshots?days=365", headers=headers)
    assert history.status_code == 200
    assert history.json()["snapshots_total"] == 2
    assert history.json()["snapshots"][0]["metrics"]["active_findings_total"] == 1
    assert history.json()["snapshots"][1]["metrics"]["active_findings_total"] == 0
    assert "cannot be reconstructed" in history.json()["limitations"]


def test_security_posture_snapshots_are_workspace_scoped_and_capture_requires_admin(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _analytics_workspace(client, "snapshot-scope-a@example.test")
    headers_b = _analytics_workspace(client, "snapshot-scope-b@example.test")
    created = client.post("/api/v2/analytics/snapshots", headers=headers_a)
    assert created.status_code == 201
    own = client.get("/api/v2/analytics/snapshots", headers=headers_a)
    other = client.get("/api/v2/analytics/snapshots", headers=headers_b)
    assert own.status_code == 200
    assert own.json()["snapshots_total"] == 1
    assert other.status_code == 200
    assert other.json()["snapshots_total"] == 0
    assert client.get("/api/v2/analytics/snapshots").status_code == 401


def test_security_monitoring_detects_risk_increase_between_snapshots(authenticated_db_client):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "monitoring-alerts-owner@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Monitoring QA Target", "url": "https://monitoring-qa.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-MONITORING",
        "scope_hosts": ["monitoring-qa.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    first = client.post("/api/v2/analytics/snapshots", headers=headers)
    assert first.status_code == 201
    no_baseline = client.get("/api/v2/analytics/monitoring", headers=headers)
    assert no_baseline.status_code == 200
    assert no_baseline.json()["baseline_available"] is False

    review = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "sportsbook",
        "filename": "monitoring_bets.py",
        "source": 'cursor.execute(f"SELECT * FROM bets WHERE id={bet_id}")',
    })
    assert review.status_code == 201
    second = client.post("/api/v2/analytics/snapshots", headers=headers)
    assert second.status_code == 201

    monitoring = client.get("/api/v2/analytics/monitoring", headers=headers)
    assert monitoring.status_code == 200
    body = monitoring.json()
    assert body["baseline_available"] is True
    assert body["snapshots_compared"] == 2
    assert body["delta"]["active_findings_total"] == 1
    assert body["delta"]["risk_points"] == 7.0
    codes = {item["code"] for item in body["alerts"]}
    assert "RISK_SCORE_INCREASED" in codes
    assert "HIGH_FINDINGS_INCREASED" in codes


def test_security_monitoring_is_workspace_scoped_and_requires_authentication(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _analytics_workspace(client, "monitoring-scope-a@example.test")
    headers_b = _analytics_workspace(client, "monitoring-scope-b@example.test")
    created = client.post("/api/v2/analytics/snapshots", headers=headers_a)
    assert created.status_code == 201
    own = client.get("/api/v2/analytics/monitoring", headers=headers_a)
    other = client.get("/api/v2/analytics/monitoring", headers=headers_b)
    assert own.status_code == 200
    assert own.json()["baseline_available"] is False
    assert other.status_code == 200
    assert other.json()["snapshots_compared"] == 0
    assert client.get("/api/v2/analytics/monitoring").status_code == 401


def test_scheduled_posture_snapshot_cron_requires_secret_and_captures_workspace(authenticated_db_client, monkeypatch):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "scheduled-snapshot-owner@example.test")
    monkeypatch.setenv("CRON_SECRET", "test-cron-secret-value")
    denied = client.get("/api/v2/internal/cron/posture-snapshots")
    assert denied.status_code == 401
    invalid = client.get("/api/v2/internal/cron/posture-snapshots", headers={
        "Authorization": "Bearer wrong-secret",
    })
    assert invalid.status_code == 401
    response = client.get("/api/v2/internal/cron/posture-snapshots", headers={
        "Authorization": "Bearer test-cron-secret-value",
    })
    assert response.status_code == 200
    assert response.json()["workspaces_processed"] >= 1
    history = client.get("/api/v2/analytics/snapshots?days=365", headers=headers)
    assert history.status_code == 200
    assert any(item["metrics"].get("capture_source") == "scheduled_cron" for item in history.json()["snapshots"])


def test_security_alerts_persist_deduplicate_acknowledge_and_resolve(authenticated_db_client):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "alert-centre-owner@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Alert Centre QA", "url": "https://alert-centre.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-ALERT-CENTRE",
        "scope_hosts": ["alert-centre.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    first = client.post("/api/v2/analytics/snapshots", headers=headers)
    assert first.status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "wallet",
        "filename": "wallet_alert.py",
        "source": 'cursor.execute(f"SELECT * FROM wallet WHERE id={wallet_id}")',
    })
    assert review.status_code == 201
    second = client.post("/api/v2/analytics/snapshots", headers=headers)
    assert second.status_code == 201

    evaluated = client.post("/api/v2/alerts/evaluate", headers=headers)
    assert evaluated.status_code == 200
    assert evaluated.json()["created"] >= 1
    alert_id = evaluated.json()["alerts"][0]["id"]
    again = client.post("/api/v2/alerts/evaluate", headers=headers)
    assert again.status_code == 200
    assert again.json()["created"] == 0

    listed = client.get("/api/v2/alerts?status=open", headers=headers)
    assert listed.status_code == 200
    assert listed.json()["alerts_total"] >= 1
    ack = client.patch("/api/v2/alerts/" + alert_id, headers=headers, json={"status": "acknowledged"})
    assert ack.status_code == 200
    assert ack.json()["status"] == "acknowledged"
    resolved = client.patch("/api/v2/alerts/" + alert_id, headers=headers, json={"status": "resolved"})
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"


def test_security_alerts_are_workspace_scoped_and_require_authentication(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _analytics_workspace(client, "alert-scope-a@example.test")
    headers_b = _analytics_workspace(client, "alert-scope-b@example.test")
    for headers, domain in ((headers_a, "alert-a.example.test"),):
        target = client.post("/api/v2/targets", headers=headers, json={
            "name": "Alert Scope QA", "url": "https://" + domain,
            "environment": "qa", "authorisation_reference": "AUTH-" + domain,
            "scope_hosts": [domain], "excluded_paths": [],
        })
        client.post("/api/v2/analytics/snapshots", headers=headers)
        client.post("/api/v2/reviews/source", headers=headers, json={
            "target_id": target.json()["id"], "module": "casino",
            "filename": "casino_alert.py",
            "source": 'cursor.execute(f"SELECT * FROM games WHERE id={game_id}")',
        })
        client.post("/api/v2/analytics/snapshots", headers=headers)
        client.post("/api/v2/alerts/evaluate", headers=headers)
    own = client.get("/api/v2/alerts", headers=headers_a)
    other = client.get("/api/v2/alerts", headers=headers_b)
    assert own.status_code == 200
    assert own.json()["alerts_total"] >= 1
    assert other.status_code == 200
    assert other.json()["alerts_total"] == 0
    assert client.get("/api/v2/alerts").status_code == 401


def test_scheduled_snapshot_automatically_persists_posture_alerts(authenticated_db_client, monkeypatch):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "scheduled-alert-owner@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Scheduled Alert QA", "url": "https://scheduled-alert.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-SCHEDULED-ALERT",
        "scope_hosts": ["scheduled-alert.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    baseline = client.post("/api/v2/analytics/snapshots", headers=headers)
    assert baseline.status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "payments",
        "filename": "payment_query.py",
        "source": 'cursor.execute(f"SELECT * FROM payments WHERE id={payment_id}")',
    })
    assert review.status_code == 201
    monkeypatch.setenv("CRON_SECRET", "scheduled-alert-secret")
    captured = client.get("/api/v2/internal/cron/posture-snapshots", headers={
        "Authorization": "Bearer scheduled-alert-secret",
    })
    assert captured.status_code == 200
    alerts = client.get("/api/v2/alerts", headers=headers)
    assert alerts.status_code == 200
    assert alerts.json()["alerts_total"] >= 1
    assert any(item["code"] in {
        "RISK_SCORE_INCREASED", "HIGH_FINDINGS_INCREASED",
        "CRITICAL_FINDINGS_INCREASED",
    } for item in alerts.json()["alerts"])


def test_notification_preferences_and_outbox_are_workspace_scoped(authenticated_db_client, monkeypatch):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "notification-owner@example.test")
    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_FROM", "sqlguard@example.test")
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/test/test/test")
    saved = client.put("/api/v2/notifications/preferences", headers=headers, json={
        "minimum_severity": "medium", "email_enabled": True,
        "email_recipient": "security@example.test", "slack_enabled": True,
    })
    assert saved.status_code == 200
    assert saved.json()["email_recipient"] == "security@example.test"
    assert "SLACK_WEBHOOK_URL" not in str(saved.json())

    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Notification QA", "url": "https://notification.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-NOTIFY",
        "scope_hosts": ["notification.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    assert client.post("/api/v2/analytics/snapshots", headers=headers).status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "payments",
        "filename": "notification_query.py",
        "source": 'cursor.execute(f"SELECT * FROM payments WHERE id={payment_id}")',
    })
    assert review.status_code == 201
    assert client.post("/api/v2/analytics/snapshots", headers=headers).status_code == 201
    evaluated = client.post("/api/v2/alerts/evaluate", headers=headers)
    assert evaluated.status_code == 200
    deliveries = client.get("/api/v2/notifications/deliveries", headers=headers)
    assert deliveries.status_code == 200
    assert {item["channel"] for item in deliveries.json()["deliveries"]} == {"email", "slack"}
    assert all(item["status"] == "queued" for item in deliveries.json()["deliveries"])


def test_notification_preferences_reject_unconfigured_provider(authenticated_db_client, monkeypatch):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "notification-provider-owner@example.test")
    monkeypatch.delenv("SMTP_HOST", raising=False)
    response = client.put("/api/v2/notifications/preferences", headers=headers, json={
        "minimum_severity": "high", "email_enabled": True,
        "email_recipient": "security@example.test", "slack_enabled": False,
    })
    assert response.status_code == 409


def test_security_intelligence_risk_movement_and_recurrence(authenticated_db_client):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "intelligence-owner@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Intelligence QA", "url": "https://intelligence.example.test",
        "environment": "qa", "authorisation_reference": "AUTH-INTELLIGENCE",
        "scope_hosts": ["intelligence.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    assert client.post("/api/v2/analytics/snapshots", headers=headers).status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "wallet",
        "filename": "wallet_intelligence.py",
        "source": 'cursor.execute(f"SELECT * FROM wallet WHERE id={wallet_id}")',
    })
    assert review.status_code == 201
    finding_id = review.json()["findings"][0]["id"]
    assert client.patch("/api/v2/findings/" + finding_id, headers=headers, json={"status": "resolved"}).status_code == 200
    assert client.patch("/api/v2/findings/" + finding_id, headers=headers, json={"status": "open"}).status_code == 200
    assert client.post("/api/v2/analytics/snapshots", headers=headers).status_code == 201

    result = client.get("/api/v2/analytics/intelligence?days=90", headers=headers)
    assert result.status_code == 200
    body = result.json()
    assert body["snapshot_count"] == 2
    assert body["risk_movement"]["projected_30_day_risk_points"] is not None
    assert body["target_risk"][0]["target_id"] == target.json()["id"]
    assert body["recurrence"]["recurring_findings_total"] == 1
    assert body["recurrence"]["items"][0]["reopen_events"] == 1


def test_security_intelligence_is_workspace_scoped_and_requires_auth(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _analytics_workspace(client, "intelligence-scope-a@example.test")
    headers_b = _analytics_workspace(client, "intelligence-scope-b@example.test")
    result = client.get("/api/v2/analytics/intelligence", headers=headers_a)
    assert result.status_code == 200
    assert result.json()["snapshot_count"] == 0
    other = client.get("/api/v2/analytics/intelligence", headers=headers_b)
    assert other.status_code == 200
    assert other.json()["target_risk"] == []
    assert client.get("/api/v2/analytics/intelligence").status_code == 401


def test_advanced_intelligence_reports_environment_module_and_age_buckets(authenticated_db_client):
    client = authenticated_db_client
    headers = _analytics_workspace(client, "advanced-intel-owner@example.test")
    target = client.post("/api/v2/targets", headers=headers, json={
        "name": "Production Payments", "url": "https://payments-advanced.example.test",
        "environment": "production", "authorisation_reference": "AUTH-ADVANCED",
        "scope_hosts": ["payments-advanced.example.test"], "excluded_paths": [],
    })
    assert target.status_code == 201
    review = client.post("/api/v2/reviews/source", headers=headers, json={
        "target_id": target.json()["id"], "module": "payments",
        "filename": "payments.py",
        "source": 'cursor.execute(f"SELECT * FROM payments WHERE id={payment_id}")',
    })
    assert review.status_code == 201
    finding_id = review.json()["findings"][0]["id"]
    plan = client.put("/api/v2/findings/" + finding_id + "/remediation", headers=headers, json={
        "status": "in_progress", "due_date": "2020-01-01", "notes": "Age analytics test",
    })
    assert plan.status_code == 200

    response = client.get("/api/v2/analytics/advanced-intelligence", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["active_findings_total"] == 1
    assert body["high_active"] == 1
    assert body["environments"][0]["environment"] == "production"
    assert body["environments"][0]["active_findings"] == 1
    assert body["modules"][0]["module"] == "payments"
    assert body["modules"][0]["high"] == 1
    assert sum(x["total"] for x in body["finding_age"].values()) == 1
    assert sum(x["total"] for x in body["remediation_age"].values()) == 1
    assert sum(x["overdue"] for x in body["remediation_age"].values()) == 1
    assert body["critical_high_concentration"]["total_critical_high"] == 1
    assert body["critical_high_concentration"]["targets"][0]["share_percent"] == 100.0
    assert "not CVSS" in body["limitations"]


def test_advanced_intelligence_is_workspace_scoped_and_requires_authentication(authenticated_db_client):
    client = authenticated_db_client
    headers_a = _analytics_workspace(client, "advanced-intel-a@example.test")
    headers_b = _analytics_workspace(client, "advanced-intel-b@example.test")
    target = client.post("/api/v2/targets", headers=headers_a, json={
        "name": "Private Advanced Target", "url": "https://private-advanced.example.test",
        "environment": "staging", "authorisation_reference": "AUTH-ADV-PRIVATE",
        "scope_hosts": ["private-advanced.example.test"], "excluded_paths": [],
    })
    client.post("/api/v2/reviews/source", headers=headers_a, json={
        "target_id": target.json()["id"], "module": "casino",
        "filename": "casino.py",
        "source": 'cursor.execute(f"SELECT * FROM games WHERE id={game_id}")',
    })
    own = client.get("/api/v2/analytics/advanced-intelligence", headers=headers_a)
    other = client.get("/api/v2/analytics/advanced-intelligence", headers=headers_b)
    assert own.status_code == 200
    assert own.json()["active_findings_total"] == 1
    assert other.status_code == 200
    assert other.json()["active_findings_total"] == 0
    assert other.json()["environments"] == []
    assert client.get("/api/v2/analytics/advanced-intelligence").status_code == 401
