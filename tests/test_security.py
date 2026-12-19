import pytest

from api.security import create_access_token, decode_access_token, hash_password, verify_password


def test_argon2_password_hash_and_verification():
    encoded = hash_password("Correct-Horse-Battery-2026!")
    assert encoded.startswith("$argon2id$")
    assert verify_password("Correct-Horse-Battery-2026!", encoded)
    assert not verify_password("incorrect-password", encoded)


def test_password_policy_rejects_short_password():
    with pytest.raises(ValueError):
        hash_password("short")


def test_token_requires_configured_strong_secret(monkeypatch):
    monkeypatch.delenv("SESSION_SECRET", raising=False)
    with pytest.raises(RuntimeError):
        create_access_token("user-1", "workspace-1", "owner")


def test_access_token_round_trip(monkeypatch):
    monkeypatch.setenv("SESSION_SECRET", "test-only-secret-which-is-at-least-32-bytes")
    token = create_access_token("user-1", "workspace-1", "analyst")
    claims = decode_access_token(token)
    assert claims["sub"] == "user-1"
    assert claims["workspace_id"] == "workspace-1"
    assert claims["role"] == "analyst"


def test_access_token_rejects_invalid_role(monkeypatch):
    monkeypatch.setenv("SESSION_SECRET", "test-only-secret-which-is-at-least-32-bytes")
    with pytest.raises(ValueError):
        create_access_token("user-1", "workspace-1", "superuser")
