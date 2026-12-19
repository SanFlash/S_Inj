"""Authentication primitives. Route-level enforcement is added only with persistent identity storage."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
ALGORITHM = "HS256"


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("Password must contain at least 12 characters")
    if len(password) > 1024:
        raise ValueError("Password is too long")
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError, TypeError):
        return False


def session_secret() -> str:
    secret = os.getenv("SESSION_SECRET", "")
    if len(secret.encode("utf-8")) < 32:
        raise RuntimeError("SESSION_SECRET must be configured with at least 32 bytes")
    return secret


def create_access_token(subject: str, workspace_id: str, role: str, expires_minutes: int = 30, token_version: int = 0) -> str:
    if not subject or not workspace_id or role not in {"owner", "admin", "analyst", "viewer"}:
        raise ValueError("A valid user, workspace and role are required")
    if expires_minutes < 1 or expires_minutes > 60:
        raise ValueError("Access-token lifetime must be between 1 and 60 minutes")
    now = datetime.now(timezone.utc)
    claims: dict[str, Any] = {
        "sub": subject,
        "workspace_id": workspace_id,
        "role": role,
        "ver": token_version,
        "iat": now,
        "exp": now + timedelta(minutes=expires_minutes),
        "iss": "sqlguard-ai",
        "aud": "sqlguard-api",
    }
    return jwt.encode(claims, session_secret(), algorithm=ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    return jwt.decode(
        token,
        session_secret(),
        algorithms=[ALGORITHM],
        issuer="sqlguard-ai",
        audience="sqlguard-api",
        options={"require": ["sub", "workspace_id", "role", "ver", "iat", "exp", "iss", "aud"]},
    )
