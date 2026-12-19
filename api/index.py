from __future__ import annotations

import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException\nfrom fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, HttpUrl

APP_VERSION = "0.1.0"
app = FastAPI(
    title="SQLGuard AI",
    version=APP_VERSION,
    description="Authorised, non-destructive SQL injection security assessment control plane.",
)

allowed_origins = [x.strip() for x in os.getenv("CORS_ORIGINS", "").split(",") if x.strip()]
if allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Authorization"],
    )

# In-memory demo store only. Replace with PostgreSQL before multi-user/production use.
TARGETS: dict[str, dict[str, Any]] = {}
FINDINGS: list[dict[str, Any]] = []
AUDIT: list[dict[str, Any]] = []

SECRET_PATTERNS = [
    re.compile(r"(?i)(authorization\\s*:\\s*bearer\\s+)[^\\s,;]+"),
    re.compile(r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token)(\\s*[=:]\\s*)[^\\s,;]+"),
    re.compile(r"(?i)(cookie\\s*:\\s*)[^\\r\\n]+"),
    re.compile(r"(?i)(postgres(?:ql)?://[^:\\s]+:)[^@\\s]+(@)"),
]

def redact(value: str) -> str:
    clean = value
    for pattern in SECRET_PATTERNS:
        clean = pattern.sub(lambda m: (m.group(1) if m.lastindex else "") + "[REDACTED]" + (m.group(2) if m.lastindex and m.lastindex >= 2 else ""), clean)
    return clean[:4000]

def log_event(action: str, target_id: str | None = None) -> None:
    AUDIT.append({"id": str(uuid.uuid4()), "action": action, "target_id": target_id,
                  "at": datetime.now(timezone.utc).isoformat()})

class TargetIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    url: HttpUrl
    environment: str = Field(pattern="^(local|lab|qa|staging|preproduction|production)$")
    authorisation_reference: str = Field(min_length=3, max_length=200)
    scope_hosts: list[str] = Field(min_length=1, max_length=20)
    excluded_paths: list[str] = Field(default_factory=list, max_length=100)

class AssessmentIn(BaseModel):
    target_id: str
    mode: str = Field(default="passive", pattern="^(passive|source_review)$")
    module: str = Field(default="general", pattern="^(general|sportsbook|casino|player_management|wallet|payments|bonus_engine|backoffice|api)$")

@app.get("/")
def root():
    return {"name": "SQLGuard AI", "version": APP_VERSION, "status": "operational", "mode": "safe-control-plane"}

@app.get("/api/health")
def health():
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}

@app.post("/api/targets", status_code=201)
def create_target(payload: TargetIn):
    host = (urlparse(str(payload.url)).hostname or "").lower()
    scope = [h.lower().strip() for h in payload.scope_hosts]
    if host not in scope:
        raise HTTPException(422, "Target URL hostname must be explicitly included in scope_hosts")
    if payload.environment == "production":
        # Registration is allowed; active testing remains unavailable in this control-plane release.
        pass
    target_id = str(uuid.uuid4())
    TARGETS[target_id] = {"id": target_id, **payload.model_dump(mode="json"), "created_at": datetime.now(timezone.utc).isoformat()}
    log_event("target_registered", target_id)
    return TARGETS[target_id]

@app.get("/api/targets")
def list_targets():
    return list(TARGETS.values())

@app.post("/api/assessments", status_code=202)
def create_assessment(payload: AssessmentIn):
    target = TARGETS.get(payload.target_id)
    if not target:
        raise HTTPException(404, "Target not found")
    if target["environment"] == "production" and payload.mode != "passive":
        raise HTTPException(403, "Only passive assessments are permitted for production targets")
    assessment_id = str(uuid.uuid4())
    # This initial release records a queued assessment intent. It does not send probes.
    job = {"id": assessment_id, "target_id": payload.target_id, "mode": payload.mode,
           "module": payload.module, "status": "queued", "message": "Assessment queued; scanner worker integration is not enabled in this release.",
           "created_at": datetime.now(timezone.utc).isoformat()}
    log_event("assessment_requested", payload.target_id)
    return job

@app.get("/api/findings")
def list_findings():
    return FINDINGS

@app.get("/api/audit")
def audit_log():
    return AUDIT[-100:]

@app.post("/api/tools/redact")
def redact_text(payload: dict[str, str]):
    text = payload.get("text", "")
    if not isinstance(text, str):
        raise HTTPException(422, "text must be a string")
    return {"redacted": redact(text)}
