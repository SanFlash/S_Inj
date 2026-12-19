from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from api.database import AppUser


def register(client):
    return client.post("/api/auth/register", json={
        "email": "hardening@example.test",
        "password": "Strong-Password-2026!",
        "display_name": "Security Tester",
        "workspace_name": "Hardening Workspace",
    }).json()


def bearer(token):
    return {"Authorization": "Bearer " + token}


def test_logout_revokes_existing_access_tokens(authenticated_db_client):
    account = register(authenticated_db_client)
    token = account["access_token"]
    assert authenticated_db_client.get("/api/auth/me", headers=bearer(token)).status_code == 200
    logged_out = authenticated_db_client.post("/api/auth/logout", headers=bearer(token))
    assert logged_out.status_code == 200
    assert authenticated_db_client.get("/api/auth/me", headers=bearer(token)).status_code == 401


def test_password_change_revokes_sessions_and_allows_new_login(authenticated_db_client):
    account = register(authenticated_db_client)
    old_token = account["access_token"]
    changed = authenticated_db_client.post("/api/auth/change-password", headers=bearer(old_token), json={
        "current_password": "Strong-Password-2026!",
        "new_password": "Even-Stronger-Password-2026!",
    })
    assert changed.status_code == 200
    assert authenticated_db_client.get("/api/auth/me", headers=bearer(old_token)).status_code == 401
    login = authenticated_db_client.post("/api/auth/login", json={
        "email": "hardening@example.test",
        "password": "Even-Stronger-Password-2026!",
    })
    assert login.status_code == 200


def test_five_failed_logins_lock_account_for_fifteen_minutes(authenticated_db_client):
    account = register(authenticated_db_client)
    for _ in range(4):
        response = authenticated_db_client.post("/api/auth/login", json={
            "email": "hardening@example.test", "password": "Wrong-Password-2026!"
        })
        assert response.status_code == 401
    fifth = authenticated_db_client.post("/api/auth/login", json={
        "email": "hardening@example.test", "password": "Wrong-Password-2026!"
    })
    assert fifth.status_code == 429
    correct = authenticated_db_client.post("/api/auth/login", json={
        "email": "hardening@example.test", "password": "Strong-Password-2026!"
    })
    assert correct.status_code == 429


def test_successful_login_resets_failed_attempt_counter(authenticated_db_client):
    register(authenticated_db_client)
    for _ in range(3):
        authenticated_db_client.post("/api/auth/login", json={
            "email": "hardening@example.test", "password": "Wrong-Password-2026!"
        })
    good = authenticated_db_client.post("/api/auth/login", json={
        "email": "hardening@example.test", "password": "Strong-Password-2026!"
    })
    assert good.status_code == 200
