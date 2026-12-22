"""Create the shared SQLGuard demo account in the configured PostgreSQL database.

Run after applying Alembic migrations:
    python scripts/seed_demo.py

The demo password is supplied only through DEMO_PASSWORD; it is never printed.
"""
from __future__ import annotations

import os
import uuid

from sqlalchemy import select

from api.database import AppUser, Workspace, WorkspaceMember, get_session_factory
from api.security import hash_password


def main() -> None:
    email = os.getenv("DEMO_EMAIL", "demo@sqlguard.ai").strip().lower()
    password = os.getenv("DEMO_PASSWORD", "")
    if not password or len(password) < 12:
        raise SystemExit("Set DEMO_PASSWORD to a value of at least 12 characters.")
    factory = get_session_factory()
    if factory is None:
        raise SystemExit("DATABASE_URL is not configured; demo account was not created.")

    with factory() as db:
        user = db.scalar(select(AppUser).where(AppUser.email == email))
        if user:
            print(f"Demo account already exists for {email}; password was not changed.")
            return

        user = AppUser(
            id=str(uuid.uuid4()),
            email=email,
            password_hash=hash_password(password),
            display_name="SQLGuard Demo",
            is_active=True,
            token_version=0,
            failed_login_count=0,
        )
        workspace = Workspace(
            id=str(uuid.uuid4()),
            name="SQLGuard Demo Workspace",
            created_by=user.id,
        )
        db.add(user)
        db.flush()
        db.add(workspace)
        db.flush()
        db.add(WorkspaceMember(
            workspace_id=workspace.id,
            user_id=user.id,
            role="owner",
        ))
        db.commit()
        print(f"Created demo account {email} and its demo workspace.")


if __name__ == "__main__":
    main()
