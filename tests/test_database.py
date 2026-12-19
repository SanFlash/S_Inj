from sqlalchemy import select

from api.database import AppUser, Base, Workspace, WorkspaceMember, build_engine, normalise_database_url
from sqlalchemy.orm import sessionmaker


def test_database_url_normalises_legacy_postgres_scheme():
    assert normalise_database_url("postgres://user:pass@host/db") == "postgresql+psycopg://user:pass@host/db"


def test_database_url_normalises_postgresql_scheme():
    assert normalise_database_url("postgresql://user:pass@host/db") == "postgresql+psycopg://user:pass@host/db"


def test_database_url_rejects_empty_value():
    import pytest
    with pytest.raises(ValueError):
        build_engine(" ")


def test_workspace_membership_schema_round_trip():
    engine = build_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as db:
        user = AppUser(id="11111111-1111-4111-8111-111111111111", email="owner@example.test", password_hash="argon2id-placeholder", display_name="Workspace Owner")
        db.add(user)
        db.flush()
        workspace = Workspace(id="22222222-2222-4222-8222-222222222222", name="QA Workspace", created_by=user.id)
        db.add(workspace)
        db.flush()
        member = WorkspaceMember(workspace_id=workspace.id, user_id=user.id, role="owner")
        db.add(member)
        db.commit()
        saved = db.scalar(select(WorkspaceMember).where(WorkspaceMember.user_id == user.id))
        assert saved is not None
        assert saved.role == "owner"
    engine.dispose()
