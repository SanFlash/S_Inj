from fastapi.testclient import TestClient

from api.index import app, TARGETS, FINDINGS, AUDIT, redact

client = TestClient(app)


def setup_function():
    TARGETS.clear()
    FINDINGS.clear()
    AUDIT.clear()


def register_target(environment="qa", url="https://qa.example.test", scope_hosts=None):
    return client.post(
        "/api/targets",
        json={
            "name": "QA application",
            "url": url,
            "environment": environment,
            "authorisation_reference": "SEC-TEST-001",
            "scope_hosts": scope_hosts or ["qa.example.test"],
            "excluded_paths": ["/logout"],
        },
    )


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_dashboard_is_served():
    response = client.get("/")
    assert response.status_code == 200
    assert "SQLGUARD / AI" in response.text
    assert "Register approved target" in response.text


def test_production_home_redirects_to_authenticated_console(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"] == "/api/console"


def test_target_registration_requires_exact_hostname_scope():
    response = register_target()
    assert response.status_code == 201
    assert response.json()["environment"] == "qa"


def test_target_registration_rejects_out_of_scope_hostname():
    response = register_target(
        url="https://outside.example.test",
        scope_hosts=["qa.example.test"],
    )
    assert response.status_code == 422


def test_production_passive_assessment_can_be_recorded():
    target = register_target(environment="production")
    target_id = target.json()["id"]
    response = client.post(
        "/api/assessments",
        json={"target_id": target_id, "mode": "passive", "module": "sportsbook"},
    )
    assert response.status_code == 202
    assert response.json()["status"] == "queued"
    assert "worker integration is not enabled" in response.json()["message"]


def test_unknown_target_is_rejected():
    response = client.post(
        "/api/assessments",
        json={"target_id": "00000000-0000-0000-0000-000000000000"},
    )
    assert response.status_code == 404


def test_secret_redaction_patterns():
    sample = (
        "Authorization: Bearer abc123 "
        "password=hunter2 "
        "Cookie: session=private "
        "postgresql://app:dbsecret@db.example.test/main"
    )
    cleaned = redact(sample)
    for secret in ("abc123", "hunter2", "session=private", "dbsecret"):
        assert secret not in cleaned
    assert "[REDACTED]" in cleaned


def test_redaction_caps_input_length():
    assert len(redact("x" * 5000)) == 4000



def test_scope_hostname_is_normalised_before_exact_match():
    response = register_target(scope_hosts=["QA.EXAMPLE.TEST."])
    assert response.status_code == 201
    assert response.json()["scope_hosts"] == ["qa.example.test"]


def test_scope_rejects_scheme_port_and_path_entries():
    for invalid_host in ("https://qa.example.test", "qa.example.test:443", "qa.example.test/admin"):
        response = register_target(scope_hosts=[invalid_host])
        assert response.status_code == 422


def test_scope_rejects_duplicate_hosts_after_normalisation():
    response = register_target(scope_hosts=["qa.example.test", "QA.EXAMPLE.TEST."])
    assert response.status_code == 422


def test_target_url_rejects_embedded_credentials():
    response = register_target(url="https://user:password@qa.example.test")
    assert response.status_code == 422


def test_excluded_paths_must_be_absolute_and_canonical():
    for invalid_path in ("logout", "/safe/../admin", "/safe\\\\admin", "/search?q=test", "//other.example.test/path"):
        response = client.post(
            "/api/targets",
            json={
                "name": "QA application",
                "url": "https://qa.example.test",
                "environment": "qa",
                "authorisation_reference": "SEC-TEST-001",
                "scope_hosts": ["qa.example.test"],
                "excluded_paths": [invalid_path],
            },
        )
        assert response.status_code == 422


def test_excluded_paths_accept_valid_absolute_path():
    response = client.post(
        "/api/targets",
        json={
            "name": "QA application",
            "url": "https://qa.example.test",
            "environment": "qa",
            "authorisation_reference": "SEC-TEST-001",
            "scope_hosts": ["qa.example.test"],
            "excluded_paths": ["/logout", "/account/settings"],
        },
    )
    assert response.status_code == 201



def test_passive_source_review_detects_interpolated_sql_patterns():
    target = register_target()
    target_id = target.json()["id"]
    source = '\n'.join([
        'cursor.execute(f"SELECT * FROM users WHERE name = {name}")',
        'cursor.execute("SELECT * FROM users WHERE id = " + user_id)',
        'db.query(`SELECT * FROM users WHERE id = ${userId}`)',
    ])
    response = client.post(
        "/api/reviews/source",
        json={
            "target_id": target_id,
            "module": "player_management",
            "filename": "user_repository.py",
            "source": source,
        },
    )
    assert response.status_code == 201
    data = response.json()
    assert data["status"] == "completed"
    assert data["findings_count"] == 3
    assert {item["rule_id"] for item in data["findings"]} == {
        "SG-SQL-001", "SG-SQL-002", "SG-SQL-003"
    }
    assert all(item["severity"] == "high" for item in data["findings"])
    assert all(item["line"] in (1, 2, 3) for item in data["findings"])
    assert all(item["cwe"] == "CWE-89" for item in data["findings"])
    assert all(item["target_id"] == target_id for item in data["findings"])


def test_passive_source_review_does_not_flag_parameterised_query():
    target = register_target()
    response = client.post(
        "/api/reviews/source",
        json={
            "target_id": target.json()["id"],
            "filename": "safe_repository.py",
            "source": 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
        },
    )
    assert response.status_code == 201
    assert response.json()["findings_count"] == 0


def test_passive_source_review_requires_registered_target():
    response = client.post(
        "/api/reviews/source",
        json={"target_id": "missing", "source": 'cursor.execute(f"SELECT {value}")'},
    )
    assert response.status_code == 404


def test_passive_source_review_rejects_oversized_source():
    target = register_target()
    response = client.post(
        "/api/reviews/source",
        json={"target_id": target.json()["id"], "source": "x" * 50001},
    )
    assert response.status_code == 422



def test_findings_filters_and_pagination():
    target = register_target()
    response = client.post(
        "/api/reviews/source",
        json={
            "target_id": target.json()["id"],
            "module": "wallet",
            "filename": "wallet.py",
            "source": 'cursor.execute(f"SELECT balance FROM wallets WHERE id = {wallet_id}")',
        },
    )
    assert response.status_code == 201
    result = client.get("/api/findings?module=wallet&status=open&limit=1&offset=0")
    assert result.status_code == 200
    data = result.json()
    assert data["total"] == 1
    assert len(data["items"]) == 1
    assert data["items"][0]["module"] == "wallet"


def test_finding_status_update_is_audited():
    target = register_target()
    review = client.post(
        "/api/reviews/source",
        json={
            "target_id": target.json()["id"],
            "filename": "unsafe.py",
            "source": 'cursor.execute(f"SELECT {value}")',
        },
    )
    finding_id = review.json()["findings"][0]["id"]
    response = client.patch(
        f"/api/findings/{finding_id}",
        json={"status": "false_positive"},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "false_positive"
    assert any("finding_status_changed:open_to_false_positive" in event["action"] for event in AUDIT)


def test_finding_status_update_rejects_invalid_status():
    response = client.patch("/api/findings/missing", json={"status": "deleted"})
    assert response.status_code == 422


def test_finding_status_update_returns_404_for_unknown_finding():
    response = client.patch(
        "/api/findings/missing",
        json={"status": "resolved"},
    )
    assert response.status_code == 404


def test_findings_limit_is_bounded():
    response = client.get("/api/findings?limit=501")
    assert response.status_code == 422



def test_dashboard_exposes_source_review_and_findings_triage():
    response = client.get("/")
    assert response.status_code == 200
    assert 'id="sourceForm"' in response.text
    assert 'id="findingList"' in response.text
    assert 'id="filterSeverity"' in response.text
    assert 'class="findingStatus"' in response.text


def test_source_review_dashboard_mentions_non_execution_safety():
    response = client.get("/")
    assert "Source is inspected as text only" in response.text
    assert "never executed" in response.text


def test_database_health_reports_unconfigured_without_database_url(monkeypatch):
    from api.database import get_engine
    monkeypatch.delenv("DATABASE_URL", raising=False)
    get_engine.cache_clear()
    response = client.get("/api/health/database")
    assert response.status_code == 200
    assert response.json() == {"status": "not_configured", "configured": False}
    get_engine.cache_clear()


def test_database_health_checks_configured_database(monkeypatch):
    from api.database import get_engine
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    get_engine.cache_clear()
    response = client.get("/api/health/database")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "configured": True}
    get_engine.cache_clear()
