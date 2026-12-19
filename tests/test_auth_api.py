import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from api.database import Base, build_engine, get_db
from api.index import app


@pytest.fixture
def auth_client(monkeypatch):
    monkeypatch.setenv("SESSION_SECRET", "test-session-secret-that-is-at-least-32-bytes-long")
    engine = build_engine("sqlite+pysqlite:///:memory:")
    # A single in-memory connection is shared by the API dependency and test.
    from sqlalchemy import create_engine
    engine.dispose()
    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override_get_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)
    engine.dispose()


def registration_payload():
    return {
        "email": "owner@example.test",
        "password": "Strong-Password-2026!",
        "display_name": "Workspace Owner",
        "workspace_name": "QA Security Workspace",
    }


def test_register_creates_user_workspace_and_owner_membership(auth_client):
    response = auth_client.post("/api/auth/register", json=registration_payload())
    assert response.status_code == 201
    data = response.json()
    assert data["user"]["email"] == "owner@example.test"
    assert data["workspace"]["role"] == "owner"
    assert data["access_token"]
    assert data["token_type"] == "bearer"


def test_duplicate_registration_returns_conflict(auth_client):
    payload = registration_payload()
    assert auth_client.post("/api/auth/register", json=payload).status_code == 201
    duplicate = {**payload, "email": " OWNER@example.test "}
    assert auth_client.post("/api/auth/register", json=duplicate).status_code == 409


def test_login_and_authenticated_workspace_endpoints(auth_client):
    auth_client.post("/api/auth/register", json=registration_payload())
    login = auth_client.post(
        "/api/auth/login",
        json={"email": "OWNER@example.test", "password": "Strong-Password-2026!"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": "Bearer " + token}
    me = auth_client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["role"] == "owner"
    workspaces = auth_client.get("/api/workspaces", headers=headers)
    assert workspaces.status_code == 200
    assert len(workspaces.json()) == 1
    assert workspaces.json()[0]["role"] == "owner"


def test_login_does_not_disclose_whether_email_exists(auth_client):
    response = auth_client.post(
        "/api/auth/login",
        json={"email": "missing@example.test", "password": "incorrect-password"},
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password"


def test_authenticated_endpoint_requires_bearer_token(auth_client):
    response = auth_client.get("/api/auth/me")
    assert response.status_code == 401


def test_short_registration_password_is_rejected(auth_client):
    payload = {**registration_payload(), "password": "short"}
    assert auth_client.post("/api/auth/register", json=payload).status_code == 422
