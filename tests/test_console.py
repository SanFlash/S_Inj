from fastapi.testclient import TestClient

from api.console import app

client = TestClient(app)


def test_workspace_console_is_served():
    response = client.get("/")
    assert response.status_code == 200
    assert "SQLGuard AI" in response.text
    assert "Create workspace" in response.text
    assert "/api/v2/targets" in response.text
    assert "/api/v2/reviews/source" in response.text


def test_console_uses_session_scoped_token_storage():
    response = client.get("/")
    assert "sessionStorage.setItem('sg_token'" in response.text
    assert "Authorization:'Bearer '+token" in response.text


def test_console_does_not_call_legacy_demo_routes():
    response = client.get("/")
    for legacy_path in ("'/api/targets'", "'/api/findings'", "'/api/audit'", "'/api/reviews/source'"):
        assert legacy_path not in response.text
