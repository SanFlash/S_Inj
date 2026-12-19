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
