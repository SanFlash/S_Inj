from fastapi.testclient import TestClient

from api.index import app


def test_legacy_memory_routes_are_disabled_in_production(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    client = TestClient(app)
    for path in ("/api/targets", "/api/assessments", "/api/reviews/source", "/api/findings", "/api/audit"):
        response = client.get(path)
        assert response.status_code == 410
        assert "authenticated /api/v2 API" in response.json()["detail"]


def test_v2_routes_are_not_blocked_by_legacy_production_guard(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    client = TestClient(app)
    response = client.get("/api/v2/targets")
    # Database is not configured in this isolated test, so the dependency returns 503.
    assert response.status_code == 503
