def _register(client, email):
    response = client.post("/api/auth/register", json={
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": "Notification User",
        "workspace_name": "Notification Workspace",
    })
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_notification_summary_is_authenticated_and_workspace_scoped(authenticated_db_client):
    client = authenticated_db_client
    owner_headers = _register(client, "notification-owner@example.test")
    other_headers = _register(client, "notification-other@example.test")

    own = client.get("/api/v2/notifications/summary", headers=owner_headers)
    other = client.get("/api/v2/notifications/summary", headers=other_headers)
    unauthenticated = client.get("/api/v2/notifications/summary")

    assert own.status_code == 200
    assert own.json()["total"] == 0
    assert own.json()["dead_letter"] == 0
    assert own.json()["retry_due"] == 0
    assert own.json()["retry_waiting"] == 0
    assert own.json()["by_channel"] == {}
    assert other.status_code == 200
    assert other.json()["total"] == 0
    assert unauthenticated.status_code == 401
