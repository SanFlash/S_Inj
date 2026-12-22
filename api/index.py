from __future__ import annotations

import csv
import io
from io import BytesIO
import ipaddress
import os
import re
import secrets
import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.responses import HTMLResponse, JSONResponse, Response, RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from api.database import Base, AppUser, Assessment, AuditEvent, EvidenceRecord, Finding, FindingEvent, FindingRemediation, FindingRemediationEvent, NotificationDelivery, NotificationPreference, SecurityAlert, SecurityPostureSnapshot, Target, WorkerInstance, WorkerJob, Workspace, WorkspaceMember, get_db, get_engine, get_session_factory
from worker.queue import cancel_queued_job, enqueue_job
from api.security import create_access_token, decode_access_token, hash_password, verify_password
from api.static_analysis import analyse_python_source
from pydantic import BaseModel, Field, HttpUrl, field_validator

APP_VERSION = "0.1.0"
app = FastAPI(
    title="SQLGuard AI",
    version=APP_VERSION,
    description="Authorised, non-destructive SQL injection security assessment control plane.",
)

@app.on_event("startup")
def initialise_temporary_local_database() -> None:
    """Bootstrap a temporary SQLite store and demo identity when explicitly enabled."""
    if os.getenv("SQLGUARD_LOCAL_SQLITE", "").lower() not in {"1", "true", "yes"}:
        return
    engine = get_engine()
    if engine is None:
        return
    Base.metadata.create_all(bind=engine)
    email = os.getenv("DEMO_EMAIL", "demo@sqlguard.ai").strip().lower()
    password = os.getenv("DEMO_PASSWORD", "")
    if not password:
        return
    factory = get_session_factory()
    if factory is None:
        return
    with factory() as db:
        user = db.scalar(select(AppUser).where(AppUser.email == email))
        if user is not None:
            return
        user = AppUser(
            id=str(uuid.uuid4()), email=email, password_hash=hash_password(password),
            display_name="SQLGuard Demo", is_active=True, token_version=0,
            failed_login_count=0,
        )
        workspace = Workspace(
            id=str(uuid.uuid4()), name="SQLGuard Demo Workspace", created_by=user.id,
        )
        db.add(user)
        db.flush()
        db.add(workspace)
        db.flush()
        db.add(WorkspaceMember(workspace_id=workspace.id, user_id=user.id, role="owner"))
        db.commit()


# Expose the separate workspace console under the same deployed ASGI application.
from api.console import app as console_app
app.mount("/api/console", console_app)

LEGACY_DEMO_PATHS = {
    "/api/targets",
    "/api/assessments",
    "/api/reviews/source",
    "/api/findings",
    "/api/audit",
}


@app.middleware("http")
async def disable_legacy_demo_routes_in_production(request, call_next):
    if os.getenv("APP_ENV", "").strip().lower() == "production":
        path = request.url.path
        is_legacy_finding_item = path.startswith("/api/findings/")
        if path in LEGACY_DEMO_PATHS or is_legacy_finding_item:
            return JSONResponse(
                status_code=410,
                content={"detail": "Legacy in-memory endpoint disabled in production. Use the authenticated /api/v2 API."},
            )
    return await call_next(request)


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
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s,;]+"),
    re.compile(r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token)(\s*[=:]\s*)[^\s,;]+"),
    re.compile(r"(?i)(cookie\s*:\s*)[^\r\n]+"),
    re.compile(r"(?i)(postgres(?:ql)?://[^:\s]+:)[^@\s]+(@)"),
]

def redact(value: str) -> str:
    clean = value
    for pattern in SECRET_PATTERNS:
        clean = pattern.sub(lambda m: (m.group(1) if m.lastindex else "") + "[REDACTED]" + (m.group(2) if m.lastindex and m.lastindex >= 2 else ""), clean)
    return clean[:4000]

def log_event(action: str, target_id: str | None = None) -> None:
    AUDIT.append({"id": str(uuid.uuid4()), "action": action, "target_id": target_id,
                  "at": datetime.now(timezone.utc).isoformat()})

def normalize_hostname(value: str) -> str:
    """Return a strict canonical hostname/IP or reject ambiguous scope entries."""
    host = value.strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or any(char in host for char in "/\\?#@") or "://" in host:
        raise ValueError("Scope entries must be hostnames or IP addresses without schemes, ports, or paths")
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        if ":" in host:
            raise ValueError("Ports and malformed IP addresses are not valid scope host entries")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Invalid internationalised hostname") from exc
    if len(host) > 253:
        raise ValueError("Hostname is too long")
    labels = host.split(".")
    if any(not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) for label in labels):
        raise ValueError("Invalid hostname format")
    return host


class RegisterIn(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=12, max_length=1024)
    display_name: str = Field(min_length=2, max_length=120)
    workspace_name: str = Field(min_length=2, max_length=120)

    @field_validator("email")
    @classmethod
    def normalise_email(cls, value: str) -> str:
        email = value.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            raise ValueError("Enter a valid email address")
        return email


class WorkspaceMemberIn(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    role: str = Field(default="analyst", pattern="^(owner|admin|analyst|viewer)$")

    @field_validator("email")
    @classmethod
    def normalise_member_email(cls, value: str) -> str:
        email = value.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            raise ValueError("Enter a valid email address")
        return email


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=12, max_length=1024)


class WorkspaceRoleIn(BaseModel):
    role: str = Field(pattern="^(owner|admin|analyst|viewer)$")


class LoginIn(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=1, max_length=1024)

    @field_validator("email")
    @classmethod
    def normalise_email(cls, value: str) -> str:
        return value.strip().lower()


bearer = HTTPBearer(auto_error=False)


def authenticated_context(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(401, "Bearer access token required", headers={"WWW-Authenticate": "Bearer"})
    try:
        claims = decode_access_token(credentials.credentials)
        user_id = str(uuid.UUID(claims["sub"]))
        workspace_id = str(uuid.UUID(claims["workspace_id"]))
    except Exception:
        raise HTTPException(401, "Invalid or expired access token", headers={"WWW-Authenticate": "Bearer"})
    member = db.scalar(select(WorkspaceMember).where(
        WorkspaceMember.user_id == user_id,
        WorkspaceMember.workspace_id == workspace_id,
    ))
    user = db.get(AppUser, user_id)
    if not user or not user.is_active or not member or claims.get("ver") != user.token_version:
        raise HTTPException(401, "Account or workspace membership is no longer active")
    return {"user": user, "workspace_id": workspace_id, "role": member.role}


class TargetIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    url: HttpUrl
    environment: str = Field(pattern="^(local|lab|qa|staging|preproduction|production)$")
    authorisation_reference: str = Field(min_length=3, max_length=200)
    scope_hosts: list[str] = Field(min_length=1, max_length=20)
    excluded_paths: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("url")
    @classmethod
    def reject_url_credentials(cls, value: HttpUrl) -> HttpUrl:
        if value.username or value.password:
            raise ValueError("Target URL must not contain embedded credentials")
        return value

    @field_validator("scope_hosts")
    @classmethod
    def validate_scope_hosts(cls, values: list[str]) -> list[str]:
        normalized = [normalize_hostname(value) for value in values]
        if len(set(normalized)) != len(normalized):
            raise ValueError("Scope hostnames must be unique after normalisation")
        return normalized

    @field_validator("excluded_paths")
    @classmethod
    def validate_excluded_paths(cls, values: list[str]) -> list[str]:
        normalized = []
        for value in values:
            path = value.strip()
            if (not path.startswith("/") or path.startswith("//") or
                    any(char in path for char in ("\\", "?", "#")) or
                    any(ord(char) < 32 for char in path)):
                raise ValueError("Excluded paths must be absolute URL paths without query strings, fragments, or backslashes")
            if any(segment in (".", "..") for segment in path.split("/")):
                raise ValueError("Excluded paths must not contain dot segments")
            normalized.append(path)
        if len(set(normalized)) != len(normalized):
            raise ValueError("Excluded paths must be unique")
        return normalized



class SourceReviewIn(BaseModel):
    target_id: str
    module: str = Field(default="general", pattern="^(general|sportsbook|casino|player_management|wallet|payments|bonus_engine|backoffice|api)$")
    filename: str = Field(default="source.txt", min_length=1, max_length=200)
    source: str = Field(min_length=1, max_length=50000)


SOURCE_RULES = [
    {
        "id": "SG-SQL-001",
        "title": "Interpolated f-string passed to SQL execution",
        "severity": "high",
        "confidence": "high",
        "category": "unsafe_query_construction",
        "cwe": "CWE-89",
        "pattern": re.compile(r"\b(?:execute|executemany)\s*\(\s*f[\"']", re.IGNORECASE),
        "remediation": "Use a parameterised query and pass values separately through the database driver's parameter binding API.",
    },
    {
        "id": "SG-SQL-002",
        "title": "String concatenation near SQL execution",
        "severity": "high",
        "confidence": "medium",
        "category": "unsafe_query_construction",
        "cwe": "CWE-89",
        "pattern": re.compile(r"\b(?:execute|executemany)\s*\([^\n]*(?:\+|\.format\s*\()", re.IGNORECASE),
        "remediation": "Do not build SQL statements by concatenating or formatting input. Use placeholders and bound parameters.",
    },
    {
        "id": "SG-SQL-003",
        "title": "Template interpolation passed to query execution",
        "severity": "high",
        "confidence": "medium",
        "category": "unsafe_query_construction",
        "cwe": "CWE-89",
        "pattern": re.compile(r"\.query\s*\(\s*[\x60][^\n]*\$\{", re.IGNORECASE),
        "remediation": "Replace interpolated template strings with the database client's parameterised query interface.",
    },
    {
        "id": "SG-SQL-006",
        "title": "Potential PHP dynamic SQL passed to query method",
        "severity": "high",
        "confidence": "medium",
        "category": "unsafe_query_construction",
        "cwe": "CWE-89",
        "pattern": re.compile(r"->(?:query|exec)\s*\(\s*[^\n]*(?:\.\s*\$[A-Za-z_]\w*|\$[A-Za-z_]\w*\s*\.)", re.IGNORECASE),
        "remediation": "Use PDO prepared statements and bind values instead of concatenating variables into SQL strings.",
    },
    {
        "id": "SG-SQL-007",
        "title": "Potential Java SQL string concatenation passed to statement execution",
        "severity": "high",
        "confidence": "medium",
        "category": "unsafe_query_construction",
        "cwe": "CWE-89",
        "pattern": re.compile(r"\b(?:executeQuery|executeUpdate|execute)\s*\(\s*[\"'][^\n]*[\"']\s*\+", re.IGNORECASE),
        "remediation": "Use PreparedStatement placeholders and bind values rather than concatenating SQL strings.",
    },
    {
        "id": "SG-SQL-008",
        "title": "Django raw SQL with dynamic string construction",
        "severity": "high",
        "confidence": "medium",
        "category": "framework_unsafe_query",
        "cwe": "CWE-89",
        "pattern": re.compile(r"\.(?:raw|extra)\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*\+)", re.IGNORECASE),
        "remediation": "Use Django ORM filters or pass values through the raw() params argument. Never interpolate user input into SQL text.",
    },
    {
        "id": "SG-SQL-009",
        "title": "SQLAlchemy text query with dynamic interpolation",
        "severity": "high",
        "confidence": "medium",
        "category": "framework_unsafe_query",
        "cwe": "CWE-89",
        "pattern": re.compile(r"\btext\s*\(\s*f[\"']", re.IGNORECASE),
        "remediation": "Use SQLAlchemy bind parameters such as text('... :value') with a separate parameter dictionary.",
    },
    {
        "id": "SG-SQL-010",
        "title": "Node.js database query with string concatenation",
        "severity": "high",
        "confidence": "medium",
        "category": "framework_unsafe_query",
        "cwe": "CWE-89",
        "pattern": re.compile(r"\b(?:query|execute)\s*\(\s*[\"'][^\n]*[\"']\s*\+", re.IGNORECASE),
        "remediation": "Use the driver's placeholder syntax and pass values separately (for example, query text plus a values array).",
    },
]


def review_source(source: str, filename: str, module: str) -> list[dict[str, Any]]:
    """Passive, bounded source-pattern review; submitted source is never imported or executed."""
    findings: list[dict[str, Any]] = []
    lines = source.splitlines()
    for line_number, line in enumerate(lines, start=1):
        for rule in SOURCE_RULES:
            extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
            framework_extensions = {
                "SG-SQL-006": {"php"},
                "SG-SQL-007": {"java"},
                "SG-SQL-008": {"py"},
                "SG-SQL-009": {"py"},
                "SG-SQL-010": {"js", "jsx", "ts", "tsx", "mjs", "cjs"},
            }
            if rule["id"] in framework_extensions and extension not in framework_extensions[rule["id"]]:
                continue
            if rule["pattern"].search(line):
                findings.append({
                    "id": str(uuid.uuid4()),
                    "rule_id": rule["id"],
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "confidence": rule["confidence"],
                    "category": rule["category"],
                    "cwe": rule["cwe"],
                    "module": module,
                    "filename": filename,
                    "line": line_number,
                    "evidence": redact(line.strip())[:500],
                    "remediation": rule["remediation"],
                    "status": "open",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                })

    # Bounded lexical source-to-sink heuristic. Track input-derived variables
    # into dynamically constructed query variables, then only flag execution
    # when the query argument itself is dynamic (not a bound parameter value).
    taint_source = re.compile(
        r"\b([A-Za-z_]\w*)\s*=\s*[^\n]*(?:request\.(?:args|form|values|json)|req\.(?:query|body|params)|input\s*\()",
        re.IGNORECASE,
    )
    tainted = {match.group(1) for line in lines if (match := taint_source.search(line))}
    sql_sink = re.compile(r"\b(?:execute|executemany)\s*\(", re.IGNORECASE)
    dynamic_queries: set[str] = set()
    for line in lines:
        assignment = re.match(r"\s*([A-Za-z_]\w*)\s*=\s*(.*)", line)
        if assignment and assignment.group(1) not in tainted:
            rhs = assignment.group(2)
            if any(re.search(r"\b" + re.escape(name) + r"\b", rhs) for name in tainted) and re.search(r"(?:\+|%|\.format\s*\(|f[\"'])", rhs, re.IGNORECASE):
                dynamic_queries.add(assignment.group(1))
    if tainted and dynamic_queries:
        for sink_match in sql_sink.finditer(source):
            open_index = source.find("(", sink_match.start())
            depth = 0
            quote = None
            escaped_char = False
            close_index = None
            for position in range(open_index, min(len(source), open_index + 1600)):
                char = source[position]
                if quote:
                    if escaped_char:
                        escaped_char = False
                    elif char == "\\":
                        escaped_char = True
                    elif char == quote:
                        quote = None
                    continue
                if char in ("'", '"', "`"):
                    quote = char
                elif char == "(":
                    depth += 1
                elif char == ")":
                    depth -= 1
                    if depth == 0:
                        close_index = position
                        break
            if close_index is None:
                continue
            call_expression = source[open_index + 1:close_index]
            if any(re.search(r"\b" + re.escape(name) + r"\b", call_expression) for name in dynamic_queries):
                sink_index = source.count("\n", 0, sink_match.start())
                sink_line = lines[sink_index] if sink_index < len(lines) else "SQL execution call"
                findings.append({
                    "id": str(uuid.uuid4()),
                    "rule_id": "SG-SQL-004",
                    "title": "Potential user-controlled value reaches dynamically constructed SQL",
                    "severity": "high",
                    "confidence": "medium",
                    "category": "source_to_sink",
                    "cwe": "CWE-89",
                    "module": module,
                    "filename": filename,
                    "line": sink_index + 1,
                    "evidence": redact(sink_line.strip())[:500],
                    "remediation": "Trace the input-derived value and bind it as a query parameter instead of embedding it in SQL text. This bounded lexical heuristic does not prove exploitability.",
                    "status": "open",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                })
                break
    # Inspect each execute(...) call with a bounded parenthesis walk. This
    # prevents a plus sign in a later, unrelated statement from being attributed
    # to an earlier call and only adds SG-SQL-005 for genuinely multiline calls.
    call_start = re.compile(r"\b(?:execute|executemany)\s*\(", re.IGNORECASE)
    for match in call_start.finditer(source):
        open_index = source.find("(", match.start())
        depth = 0
        quote = None
        escaped_char = False
        close_index = None
        for position in range(open_index, min(len(source), open_index + 1600)):
            char = source[position]
            if quote:
                if escaped_char:
                    escaped_char = False
                elif char == "\\":
                    escaped_char = True
                elif char == quote:
                    quote = None
                continue
            if char in ("'", '"', "`"):
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    close_index = position
                    break
        if close_index is None:
            continue
        expression = source[open_index + 1:close_index]
        if "\n" not in expression or not re.search(r"(?:\+\s*[A-Za-z_]|\.format\s*\()", expression):
            continue
        line_number = source.count("\n", 0, match.start()) + 1
        if not any(item["rule_id"] == "SG-SQL-005" and item["line"] == line_number for item in findings):
            evidence_line = lines[line_number - 1].strip() if line_number <= len(lines) else "Multiline SQL execution expression"
            findings.append({
                "id": str(uuid.uuid4()),
                "rule_id": "SG-SQL-005",
                "title": "Potential multiline dynamic SQL construction",
                "severity": "high",
                "confidence": "low",
                "category": "unsafe_query_construction",
                "cwe": "CWE-89",
                "module": module,
                "filename": filename,
                "line": line_number,
                "evidence": redact(evidence_line)[:500],
                "remediation": "Review the complete query expression and use driver-bound parameters. This bounded pattern may match benign code and requires human validation.",
                "status": "open",
                "created_at": datetime.now(timezone.utc).isoformat(),
            })
    if filename.rsplit(".", 1)[-1].lower() == "py":
        existing_lines = {item["line"] for item in findings if item["rule_id"] in {"SG-SQL-004", "SG-SQL-005"}}
        for ast_finding in analyse_python_source(source, filename, module):
            if ast_finding["line"] not in existing_lines:
                ast_finding["id"] = str(uuid.uuid4())
                ast_finding["created_at"] = datetime.now(timezone.utc).isoformat()
                findings.append(ast_finding)
    findings.sort(key=lambda item: (item["line"], item["rule_id"]))
    return findings


class EvidenceIn(BaseModel):
    assessment_id: str | None = None
    finding_id: str | None = None
    kind: str = Field(default="note", pattern="^(note|snippet|metadata)$")
    title: str = Field(min_length=2, max_length=160)
    source_label: str | None = Field(default=None, max_length=200)
    content: str = Field(min_length=1, max_length=10000)


class FindingStatusIn(BaseModel):
    status: str = Field(pattern="^(open|confirmed|false_positive|resolved)$")
    note: str | None = Field(default=None, max_length=1000)

class FindingRemediationIn(BaseModel):
    assigned_to_user_id: str | None = None
    due_date: date | None = None
    status: str = Field(default="planned", pattern="^(planned|in_progress|submitted|verified|rejected)$")
    notes: str | None = Field(default=None, max_length=5000)


class AssessmentIn(BaseModel):
    target_id: str
    mode: str = Field(default="passive", pattern="^(passive|source_review)$")
    module: str = Field(default="general", pattern="^(general|sportsbook|casino|player_management|wallet|payments|bonus_engine|backoffice|api)$")

@app.get("/", response_class=HTMLResponse)
def root():
    if os.getenv("APP_ENV", "").strip().lower() == "production":
        return RedirectResponse(url="/api/console", status_code=307)
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SQLGuard AI</title>
<style>
:root{color-scheme:dark;--bg:#080d18;--panel:#111b2c;--line:#293951;--muted:#9babc1;--text:#edf4ff;--mint:#6ce5c4}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 80% -10%,#20385b,transparent 42%),var(--bg);color:var(--text);font:15px Inter,system-ui,sans-serif}
main{max-width:1120px;margin:auto;padding:36px 22px}.bar{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}.brand{font-weight:850;letter-spacing:.18em;color:var(--mint)}.tag{border:1px solid #397765;color:#9af0d6;padding:7px 12px;border-radius:30px;font-size:12px}
h1{font-size:clamp(34px,6vw,58px);letter-spacing:-.05em;margin:42px 0 10px;line-height:1.02}.muted{color:var(--muted);line-height:1.7;max-width:720px}.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:28px}.panel{background:linear-gradient(145deg,#142137,#0e1727);border:1px solid var(--line);border-radius:17px;padding:21px}.wide{grid-column:1/-1}h2{font-size:17px;margin:0 0 16px}.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:9px}.stat{background:#0a1423;border:1px solid var(--line);border-radius:11px;padding:13px}.stat b{display:block;font-size:25px}.stat small{color:var(--muted)}
label{display:block;color:#bdcce0;font-size:12px;margin:12px 0 6px}input,select,textarea{width:100%;padding:11px 12px;background:#091321;border:1px solid #344660;border-radius:9px;color:var(--text)}textarea{min-height:150px;resize:vertical;font:12px ui-monospace,monospace}button{background:var(--mint);border:0;border-radius:9px;padding:11px 15px;font-weight:800;color:#082018;margin-top:15px;cursor:pointer}button.alt{background:#283a53;color:var(--text)}pre{background:#091321;border:1px solid #23344b;border-radius:10px;padding:12px;white-space:pre-wrap;word-break:break-word;max-height:230px;overflow:auto;color:#c8d8ed;font-size:12px}.hint{font-size:12px;color:var(--muted);line-height:1.65}
@media(max-width:720px){.grid{grid-template-columns:1fr}.wide{grid-column:auto}.stats{grid-template-columns:1fr 1fr}}
</style></head><body><main>
<div class="bar"><div class="brand">SQLGUARD / AI</div><div class="tag">AUTHORISED SECURITY REVIEW · MVP</div></div>
<h1>See risk clearly.<br>Stay in control.</h1>
<p class="muted">A scoped workspace for authorised SQL injection security reviews. Register an approved application, record passive assessment requests, and review audit activity. This release does not send scan probes or execute tests against targets.</p>
<div class="grid">
<section class="panel"><h2>Workspace overview</h2><div class="stats"><div class="stat"><b id="targetCount">—</b><small>Targets</small></div><div class="stat"><b id="findingCount">—</b><small>Findings</small></div><div class="stat"><b id="auditCount">—</b><small>Audit events</small></div></div><p class="hint" id="health">Connecting to API…</p></section>
<section class="panel"><h2>Register approved target</h2><form id="targetForm">
<label>Application name</label><input name="name" required minlength="2" placeholder="QA sportsbook portal">
<label>Base URL</label><input name="url" type="url" required placeholder="https://qa.example.com">
<label>Environment</label><select name="environment"><option>qa</option><option>lab</option><option>staging</option><option>preproduction</option><option>production</option><option>local</option></select>
<label>Approval / ticket reference</label><input name="authorisation_reference" required minlength="3" placeholder="SEC-1234">
<label>Exact in-scope hostname</label><input name="scope_hosts" required placeholder="qa.example.com">
<button type="submit">Register target</button></form><pre id="targetOutput">Registration response will appear here.</pre></section>
<section class="panel"><h2>Request passive review</h2><form id="assessmentForm">
<label>Target</label><select name="target_id" id="targetId" required><option value="">No targets registered</option></select>
<label>Application module</label><select name="module"><option>general</option><option>sportsbook</option><option>casino</option><option>player_management</option><option>wallet</option><option>payments</option><option>bonus_engine</option><option>backoffice</option><option>api</option></select>
<button type="submit">Queue passive review</button></form><pre id="assessmentOutput">No review requested.</pre><p class="hint">Requests are currently recorded only. Scanner worker integration is not enabled.</p></section>
<section class="panel"><h2>Passive source review</h2><form id="sourceForm"><label>Target</label><select name="target_id" id="reviewTarget" required><option value="">No targets registered</option></select><label>Application module</label><select name="module"><option>general</option><option>sportsbook</option><option>casino</option><option>player_management</option><option>wallet</option><option>payments</option><option>bonus_engine</option><option>backoffice</option><option>api</option></select><label>Filename</label><input name="filename" value="source.txt" maxlength="200" required><label>Source code (maximum 50 KB)</label><textarea name="source" maxlength="50000" required placeholder="Paste authorised source code for passive review…"></textarea><button type="submit">Review source</button></form><pre id="sourceOutput">No source review submitted.</pre><p class="hint">Source is inspected as text only. It is never executed or sent to the target.</p></section><section class="panel wide"><h2>Findings triage</h2><div class="stats"><div><label>Module</label><select id="filterModule"><option value="">All modules</option><option>sportsbook</option><option>casino</option><option>player_management</option><option>wallet</option><option>payments</option><option>bonus_engine</option><option>backoffice</option><option>api</option><option>general</option></select></div><div><label>Status</label><select id="filterStatus"><option value="">All statuses</option><option>open</option><option>confirmed</option><option>false_positive</option><option>resolved</option></select></div><div><label>Severity</label><select id="filterSeverity"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select></div></div><p class="hint" id="findingSummary">Loading findings…</p><div id="findingList"></div></section><section class="panel"><h2>Audit activity</h2><button class="alt" id="refresh">Refresh data</button><pre id="auditOutput">Loading…</pre></section>
<section class="panel wide"><h2>Operational safety</h2><p class="muted">Production targets are passive-only. Target hostnames must exactly match the declared scope. No payloads are sent, no database records are accessed, and no credentials are collected. Current data is held in process memory and is not durable. Authentication, persistent storage, and isolated worker execution are required before real security assessments.</p></section>
</div></main>
<script>
const el=id=>document.getElementById(id);
async function call(path,options={}){const response=await fetch(path,{...options,headers:{'Content-Type':'application/json',...(options.headers||{})}});const data=await response.json();if(!response.ok)throw new Error(typeof data.detail==='string'?data.detail:JSON.stringify(data.detail||data));return data}
async function refresh(){try{const [targets,findings,audit,health]=await Promise.all([call('/api/targets'),call('/api/findings'),call('/api/audit'),call('/api/health')]);el('targetCount').textContent=targets.length;el('findingCount').textContent=findings.total;el('reviewTarget').innerHTML=el('targetId').innerHTML;el('auditCount').textContent=audit.length;el('health').textContent='API healthy · '+health.timestamp;el('targetId').innerHTML=targets.map(t=>'<option value="'+t.id+'">'+t.name+' · '+t.environment+'</option>').join('')||'<option value="">No targets registered</option>';el('auditOutput').textContent=audit.slice().reverse().map(x=>x.at+'  '+x.action+'  '+(x.target_id||'')).join('\n')||'No activity recorded.'}catch(error){el('health').textContent='API connection error: '+error.message}}
el('targetForm').addEventListener('submit',async event=>{event.preventDefault();const value=Object.fromEntries(new FormData(event.target));value.scope_hosts=[value.scope_hosts];try{const result=await call('/api/targets',{method:'POST',body:JSON.stringify(value)});el('targetOutput').textContent=JSON.stringify(result,null,2);event.target.reset();await refresh()}catch(error){el('targetOutput').textContent=error.message}});
el('assessmentForm').addEventListener('submit',async event=>{event.preventDefault();const value=Object.fromEntries(new FormData(event.target));value.mode='passive';try{el('assessmentOutput').textContent=JSON.stringify(await call('/api/assessments',{method:'POST',body:JSON.stringify(value)}),null,2);await refresh()}catch(error){el('assessmentOutput').textContent=error.message}});
async function loadFindings(){const p=new URLSearchParams();['filterModule','filterStatus','filterSeverity'].forEach(id=>{if(el(id).value)p.set(id.replace('filter','').toLowerCase(),el(id).value)});p.set('limit','100');const d=await call('/api/findings?'+p.toString());el('findingSummary').textContent=d.total+' finding(s), showing '+d.items.length;el('findingList').innerHTML=d.items.map(f=>'<div class="panel" style="margin:10px 0"><b>'+String(f.title).replace(/[<>]/g,'')+'</b><p>'+f.severity+' · '+f.confidence+' confidence · '+f.module+' · '+f.filename+':'+f.line+' · '+f.cwe+'</p><pre>'+String(f.evidence).replace(/[<>]/g,'')+'</pre><p>'+String(f.remediation).replace(/[<>]/g,'')+'</p><select data-id="'+f.id+'" class="findingStatus"><option '+(f.status==='open'?'selected':'')+'>open</option><option '+(f.status==='confirmed'?'selected':'')+'>confirmed</option><option '+(f.status==='false_positive'?'selected':'')+'>false_positive</option><option '+(f.status==='resolved'?'selected':'')+'>resolved</option></select></div>').join('')||'No findings match these filters.'}
el('sourceForm').addEventListener('submit',async e=>{e.preventDefault();const v=Object.fromEntries(new FormData(e.target));try{const d=await call('/api/reviews/source',{method:'POST',body:JSON.stringify(v)});el('sourceOutput').textContent=JSON.stringify(d,null,2);await refresh()}catch(x){el('sourceOutput').textContent=x.message}});
['filterModule','filterStatus','filterSeverity'].forEach(id=>el(id).addEventListener('change',()=>loadFindings()));
el('findingList').addEventListener('change',async e=>{const x=e.target.closest('.findingStatus');if(!x)return;try{await call('/api/findings/'+x.dataset.id,{method:'PATCH',body:JSON.stringify({status:x.value})});await refresh()}catch(err){el('findingSummary').textContent=err.message}});
el('refresh').addEventListener('click',refresh);refresh();
</script></body></html>"""

@app.post("/api/auth/register", status_code=201)
def register(payload: RegisterIn, db: Session = Depends(get_db)):
    user = AppUser(
        id=str(uuid.uuid4()),
        email=payload.email,
        password_hash=hash_password(payload.password),
        display_name=payload.display_name.strip(),
        is_active=True,
        # Set before token creation; SQLAlchemy column defaults are applied
        # at INSERT/flush time and would otherwise leave the JWT claim null.
        token_version=0,
        failed_login_count=0,
    )
    workspace = Workspace(id=str(uuid.uuid4()), name=payload.workspace_name.strip(), created_by=user.id)
    membership = WorkspaceMember(workspace_id=workspace.id, user_id=user.id, role="owner")
    # Validate signing configuration before committing any account records.
    try:
        token = create_access_token(user.id, workspace.id, "owner", token_version=user.token_version)
    except RuntimeError as exc:
        raise HTTPException(503, str(exc))
    try:
        db.add(user)
        db.flush()
        db.add(workspace)
        db.flush()
        db.add(membership)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "An account with this email already exists")
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {"id": user.id, "email": user.email, "display_name": user.display_name},
        "workspace": {"id": workspace.id, "name": workspace.name, "role": "owner"},
    }


@app.post("/api/auth/login")
def login(payload: LoginIn, db: Session = Depends(get_db)):
    user = db.scalar(select(AppUser).where(AppUser.email == payload.email))
    now = datetime.now(timezone.utc)
    if not user or not user.is_active:
        raise HTTPException(401, "Invalid email or password")
    locked_until = user.locked_until
    if locked_until and locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    if locked_until and locked_until > now:
        raise HTTPException(429, "Account temporarily locked after repeated failed sign-in attempts. Try again later.")
    if not verify_password(payload.password, user.password_hash):
        user.failed_login_count += 1
        if user.failed_login_count >= 5:
            user.failed_login_count = 0
            user.locked_until = now + timedelta(minutes=15)
        db.commit()
        if user.locked_until:
            raise HTTPException(429, "Account temporarily locked after repeated failed sign-in attempts. Try again later.")
        raise HTTPException(401, "Invalid email or password")
    user.failed_login_count = 0
    user.locked_until = None
    db.commit()
    membership = db.scalar(
        select(WorkspaceMember).where(WorkspaceMember.user_id == user.id).order_by(WorkspaceMember.created_at)
    )
    if not membership:
        raise HTTPException(403, "No active workspace membership")
    token = create_access_token(user.id, membership.workspace_id, membership.role, token_version=user.token_version)
    workspace = db.get(Workspace, membership.workspace_id)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {"id": user.id, "email": user.email, "display_name": user.display_name},
        "workspace": {"id": membership.workspace_id, "name": workspace.name, "role": membership.role},
    }


@app.post("/api/auth/logout")
def logout(context: dict[str, Any] = Depends(authenticated_context), db: Session = Depends(get_db)):
    user = context["user"]
    user.token_version += 1
    db.commit()
    return {"status": "signed_out", "message": "All existing access tokens for this account have been revoked."}


@app.post("/api/auth/change-password")
def change_password(payload: PasswordChangeIn, context: dict[str, Any] = Depends(authenticated_context),
                    db: Session = Depends(get_db)):
    user = context["user"]
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(400, "Current password is incorrect")
    if payload.current_password == payload.new_password:
        raise HTTPException(400, "New password must differ from the current password")
    user.password_hash = hash_password(payload.new_password)
    user.token_version += 1
    user.failed_login_count = 0
    user.locked_until = None
    db.commit()
    return {"status": "password_changed", "message": "Password updated. Sign in again with the new password."}


@app.get("/api/auth/me")
def auth_me(context: dict[str, Any] = Depends(authenticated_context)):
    user = context["user"]
    return {
        "user": {"id": user.id, "email": user.email, "display_name": user.display_name},
        "workspace_id": context["workspace_id"],
        "role": context["role"],
    }


@app.get("/api/workspaces")
def list_workspaces(context: dict[str, Any] = Depends(authenticated_context), db: Session = Depends(get_db)):
    rows = db.execute(
        select(Workspace, WorkspaceMember.role)
        .join(WorkspaceMember, WorkspaceMember.workspace_id == Workspace.id)
        .where(WorkspaceMember.user_id == context["user"].id)
        .order_by(Workspace.created_at)
    ).all()
    return [{"id": workspace.id, "name": workspace.name, "role": role} for workspace, role in rows]




@app.post("/api/workspaces/{workspace_id}/switch")
def switch_workspace(workspace_id: str, context: dict[str, Any] = Depends(authenticated_context), db: Session = Depends(get_db)):
    try:
        workspace_id = str(uuid.UUID(workspace_id))
    except ValueError:
        raise HTTPException(404, "Workspace not found")
    membership = db.get(WorkspaceMember, (workspace_id, context["user"].id))
    if not membership:
        raise HTTPException(404, "Workspace not found")
    workspace = db.get(Workspace, workspace_id)
    token = create_access_token(context["user"].id, workspace_id, membership.role, token_version=context["user"].token_version)
    return {"access_token": token, "token_type": "bearer",
            "workspace": {"id": workspace.id, "name": workspace.name, "role": membership.role}}


@app.get("/api/v2/members")
def list_workspace_members(context: dict[str, Any] = Depends(authenticated_context), db: Session = Depends(get_db)):
    rows = db.execute(
        select(AppUser, WorkspaceMember.role, WorkspaceMember.created_at)
        .join(WorkspaceMember, WorkspaceMember.user_id == AppUser.id)
        .where(WorkspaceMember.workspace_id == context["workspace_id"])
        .order_by(WorkspaceMember.created_at)
    ).all()
    return [{"user_id": user.id, "email": user.email, "display_name": user.display_name,
             "role": role, "joined_at": joined.isoformat() if joined else None}
            for user, role, joined in rows]


@app.post("/api/v2/members", status_code=201)
def add_workspace_member(payload: WorkspaceMemberIn, context: dict[str, Any] = Depends(authenticated_context),
                         db: Session = Depends(get_db)):
    require_role(context, "owner")
    user = db.scalar(select(AppUser).where(AppUser.email == payload.email))
    if not user or not user.is_active:
        raise HTTPException(404, "An active registered account with this email was not found")
    if db.get(WorkspaceMember, (context["workspace_id"], user.id)):
        raise HTTPException(409, "User is already a member of this workspace")
    db.add(WorkspaceMember(workspace_id=context["workspace_id"], user_id=user.id, role=payload.role))
    record_audit(db, context, "workspace_member_added", "user", user.id, {"role": payload.role})
    db.commit()
    return {"user_id": user.id, "email": user.email, "display_name": user.display_name, "role": payload.role}


@app.patch("/api/v2/members/{user_id}")
def update_workspace_member_role(user_id: str, payload: WorkspaceRoleIn,
                                 context: dict[str, Any] = Depends(authenticated_context),
                                 db: Session = Depends(get_db)):
    require_role(context, "owner")
    try:
        user_id = str(uuid.UUID(user_id))
    except ValueError:
        raise HTTPException(404, "Workspace member not found")
    member = db.get(WorkspaceMember, (context["workspace_id"], user_id))
    if not member:
        raise HTTPException(404, "Workspace member not found")
    if member.role == "owner" and payload.role != "owner":
        owners = db.scalar(select(func.count()).select_from(WorkspaceMember).where(
            WorkspaceMember.workspace_id == context["workspace_id"], WorkspaceMember.role == "owner")) or 0
        if owners <= 1:
            raise HTTPException(409, "The workspace must retain at least one owner")
    previous = member.role
    member.role = payload.role
    record_audit(db, context, "workspace_member_role_changed", "user", user_id,
                 {"from": previous, "to": payload.role})
    db.commit()
    return {"user_id": user_id, "role": member.role}


@app.delete("/api/v2/members/{user_id}")
def remove_workspace_member(user_id: str, context: dict[str, Any] = Depends(authenticated_context),
                            db: Session = Depends(get_db)):
    require_role(context, "owner")
    try:
        user_id = str(uuid.UUID(user_id))
    except ValueError:
        raise HTTPException(404, "Workspace member not found")
    member = db.get(WorkspaceMember, (context["workspace_id"], user_id))
    if not member:
        raise HTTPException(404, "Workspace member not found")
    if member.role == "owner":
        owners = db.scalar(select(func.count()).select_from(WorkspaceMember).where(
            WorkspaceMember.workspace_id == context["workspace_id"], WorkspaceMember.role == "owner")) or 0
        if owners <= 1:
            raise HTTPException(409, "The last workspace owner cannot be removed")
    record_audit(db, context, "workspace_member_removed", "user", user_id)
    db.delete(member)
    db.commit()
    return {"status": "removed", "user_id": user_id}


def require_role(context: dict[str, Any], *roles: str) -> None:
    if context["role"] not in roles:
        raise HTTPException(403, "Your workspace role does not permit this operation")


def record_audit(
    db: Session,
    context: dict[str, Any],
    action: str,
    resource_type: str | None = None,
    resource_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    db.add(AuditEvent(
        id=str(uuid.uuid4()),
        workspace_id=context["workspace_id"],
        actor_user_id=context["user"].id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        metadata_redacted=metadata or {},
    ))


def target_to_dict(target: Target) -> dict[str, Any]:
    return {
        "id": target.id,
        "name": target.name,
        "url": target.base_url,
        "environment": target.environment,
        "authorisation_reference": target.authorisation_reference,
        "scope_hosts": target.scope_hosts,
        "excluded_paths": target.excluded_paths,
        "created_at": target.created_at.isoformat() if target.created_at else None,
    }


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.id,
        "target_id": finding.target_id,
        "assessment_id": finding.assessment_id,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "category": finding.category,
        "cwe": finding.cwe,
        "module": finding.module,
        "filename": finding.filename,
        "line": finding.line,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "status": finding.status,
        "created_at": finding.created_at.isoformat() if finding.created_at else None,
        "updated_at": finding.updated_at.isoformat() if finding.updated_at else None,
    }


@app.post("/api/v2/targets", status_code=201)
def create_target_v2(
    payload: TargetIn,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    require_role(context, "owner", "admin")
    hostname = normalize_hostname(urlparse(str(payload.url)).hostname or "")
    if hostname not in payload.scope_hosts:
        raise HTTPException(422, "Target URL hostname must be explicitly included in scope_hosts")
    target = Target(
        id=str(uuid.uuid4()),
        workspace_id=context["workspace_id"],
        name=payload.name.strip(),
        base_url=str(payload.url),
        hostname=hostname,
        environment=payload.environment,
        authorisation_reference=payload.authorisation_reference.strip(),
        scope_hosts=payload.scope_hosts,
        excluded_paths=payload.excluded_paths,
        created_by=context["user"].id,
    )
    db.add(target)
    record_audit(db, context, "target_registered", "target", target.id)
    try:
        db.commit()
        db.refresh(target)
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "A target with this name and hostname already exists in this workspace")
    return target_to_dict(target)


@app.get("/api/v2/targets")
def list_targets_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(Target).where(Target.workspace_id == context["workspace_id"]).order_by(Target.created_at.desc())
    ).all()
    return [target_to_dict(item) for item in rows]


@app.post("/api/v2/assessments", status_code=202)
def create_assessment_v2(
    payload: AssessmentIn,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    require_role(context, "owner", "admin", "analyst")
    target = db.scalar(select(Target).where(
        Target.id == payload.target_id,
        Target.workspace_id == context["workspace_id"],
    ))
    if not target:
        raise HTTPException(404, "Target not found in this workspace")
    if target.environment == "production" and payload.mode != "passive":
        raise HTTPException(403, "Only passive assessments are permitted for production targets")
    assessment = Assessment(
        id=str(uuid.uuid4()),
        workspace_id=context["workspace_id"],
        target_id=target.id,
        requested_by=context["user"].id,
        mode=payload.mode,
        module=payload.module,
        status="queued",
    )
    db.add(assessment)
    enqueue_job(
        db,
        workspace_id=context["workspace_id"],
        assessment_id=assessment.id,
        job_type="passive_preflight",
    )
    record_audit(db, context, "assessment_requested", "assessment", assessment.id, {"mode": payload.mode, "module": payload.module})
    db.commit()
    return {
        "id": assessment.id,
        "target_id": target.id,
        "mode": assessment.mode,
        "module": assessment.module,
        "status": assessment.status,
        "message": "Assessment and passive preflight job queued. No target network probes are performed.",
    }


@app.get("/api/v2/assessments")
def list_assessments_v2(
    target_id: str | None = None,
    status: str | None = Query(default=None, pattern="^(queued|running|completed|failed|cancelled)$"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    filters = [Assessment.workspace_id == context["workspace_id"]]
    if target_id:
        filters.append(Assessment.target_id == target_id)
    if status:
        filters.append(Assessment.status == status)
    total = db.scalar(select(func.count()).select_from(Assessment).where(*filters)) or 0
    rows = db.scalars(
        select(Assessment).where(*filters)
        .order_by(Assessment.created_at.desc()).limit(limit).offset(offset)
    ).all()
    return {
        "items": [{
            "id": item.id, "target_id": item.target_id, "mode": item.mode,
            "module": item.module, "status": item.status,
            "created_at": item.created_at.isoformat() if item.created_at else None,
        } for item in rows],
        "total": total, "limit": limit, "offset": offset,
    }


@app.get("/api/v2/assessments/{assessment_id}")
def get_assessment_v2(
    assessment_id: str,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    assessment = db.scalar(select(Assessment).where(
        Assessment.id == assessment_id,
        Assessment.workspace_id == context["workspace_id"],
    ))
    if not assessment:
        raise HTTPException(404, "Assessment not found")
    return {
        "id": assessment.id, "target_id": assessment.target_id,
        "mode": assessment.mode, "module": assessment.module,
        "status": assessment.status,
        "created_at": assessment.created_at.isoformat() if assessment.created_at else None,
    }


@app.post("/api/v2/assessments/{assessment_id}/cancel")
def cancel_assessment_v2(
    assessment_id: str,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    require_role(context, "owner", "admin", "analyst")
    assessment = db.scalar(select(Assessment).where(
        Assessment.id == assessment_id,
        Assessment.workspace_id == context["workspace_id"],
    ))
    if not assessment:
        raise HTTPException(404, "Assessment not found")
    if assessment.status != "queued":
        raise HTTPException(409, "Only queued assessments can be cancelled")
    assessment.status = "cancelled"
    job = db.scalar(select(WorkerJob).where(
        WorkerJob.assessment_id == assessment.id,
        WorkerJob.workspace_id == context["workspace_id"],
    ))
    if job and job.status == "queued":
        cancel_queued_job(db, job_id=job.id, workspace_id=context["workspace_id"])
    record_audit(db, context, "assessment_cancelled", "assessment", assessment.id)
    db.commit()
    db.refresh(assessment)
    return {
        "id": assessment.id, "target_id": assessment.target_id,
        "mode": assessment.mode, "module": assessment.module,
        "status": assessment.status,
        "message": "Queued assessment intent cancelled. No scanner work was running.",
    }


@app.post("/api/v2/evidence", status_code=201)
def create_evidence_v2(
    payload: EvidenceIn,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    require_role(context, "owner", "admin", "analyst")
    if not payload.assessment_id and not payload.finding_id:
        raise HTTPException(422, "Evidence must be linked to an assessment or finding")
    assessment = None
    finding = None
    if payload.assessment_id:
        assessment = db.scalar(select(Assessment).where(
            Assessment.id == payload.assessment_id,
            Assessment.workspace_id == context["workspace_id"],
        ))
        if not assessment:
            raise HTTPException(404, "Assessment not found in this workspace")
    if payload.finding_id:
        finding = db.scalar(select(Finding).where(
            Finding.id == payload.finding_id,
            Finding.workspace_id == context["workspace_id"],
        ))
        if not finding:
            raise HTTPException(404, "Finding not found in this workspace")
        if assessment and finding.assessment_id != assessment.id:
            raise HTTPException(422, "Finding does not belong to the supplied assessment")
        if assessment is None and finding.assessment_id:
            assessment = db.get(Assessment, finding.assessment_id)
    record = EvidenceRecord(
        id=str(uuid.uuid4()),
        workspace_id=context["workspace_id"],
        assessment_id=assessment.id if assessment else None,
        finding_id=finding.id if finding else None,
        created_by=context["user"].id,
        kind=payload.kind,
        title=payload.title.strip(),
        source_label=payload.source_label.strip() if payload.source_label else None,
        content_redacted=redact(payload.content)[:4000],
    )
    db.add(record)
    record_audit(db, context, "evidence_recorded", "assessment" if assessment else "finding",
                 assessment.id if assessment else finding.id, {"kind": payload.kind, "title": payload.title.strip()})
    db.commit()
    db.refresh(record)
    return {
        "id": record.id, "assessment_id": record.assessment_id,
        "finding_id": record.finding_id, "kind": record.kind,
        "title": record.title, "source_label": record.source_label,
        "content": record.content_redacted,
        "created_at": record.created_at.isoformat() if record.created_at else None,
    }


@app.get("/api/v2/evidence")
def list_evidence_v2(
    assessment_id: str | None = None,
    finding_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    filters = [EvidenceRecord.workspace_id == context["workspace_id"]]
    if assessment_id:
        filters.append(EvidenceRecord.assessment_id == assessment_id)
    if finding_id:
        filters.append(EvidenceRecord.finding_id == finding_id)
    total = db.scalar(select(func.count()).select_from(EvidenceRecord).where(*filters)) or 0
    rows = db.scalars(
        select(EvidenceRecord).where(*filters)
        .order_by(EvidenceRecord.created_at.desc()).limit(limit).offset(offset)
    ).all()
    return {
        "items": [{
            "id": item.id, "assessment_id": item.assessment_id,
            "finding_id": item.finding_id, "kind": item.kind,
            "title": item.title, "source_label": item.source_label,
            "content": item.content_redacted,
            "created_at": item.created_at.isoformat() if item.created_at else None,
        } for item in rows],
        "total": total, "limit": limit, "offset": offset,
    }


@app.get("/api/v2/assessments/{assessment_id}/report")
def assessment_report_v2(
    assessment_id: str,
    format: str = Query(default="json", pattern="^(json|csv|pdf)$"),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    assessment = db.scalar(select(Assessment).where(
        Assessment.id == assessment_id,
        Assessment.workspace_id == context["workspace_id"],
    ))
    if not assessment:
        raise HTTPException(404, "Assessment not found")
    target = db.scalar(select(Target).where(
        Target.id == assessment.target_id,
        Target.workspace_id == context["workspace_id"],
    ))
    findings = db.scalars(select(Finding).where(
        Finding.assessment_id == assessment.id,
        Finding.workspace_id == context["workspace_id"],
    ).order_by(Finding.created_at.asc())).all()
    finding_ids = [item.id for item in findings]
    evidence_parent_filter = [EvidenceRecord.assessment_id == assessment.id]
    if finding_ids:
        evidence_parent_filter.append(EvidenceRecord.finding_id.in_(finding_ids))
    evidence = db.scalars(select(EvidenceRecord).where(
        EvidenceRecord.workspace_id == context["workspace_id"],
        or_(*evidence_parent_filter),
    ).order_by(EvidenceRecord.created_at.asc())).all()
    report = {
        "report_version": "1.0",
        "assessment": {
            "id": assessment.id, "mode": assessment.mode,
            "module": assessment.module, "status": assessment.status,
            "created_at": assessment.created_at.isoformat() if assessment.created_at else None,
        },
        "target": {
            "id": target.id, "name": target.name, "hostname": target.hostname,
            "environment": target.environment,
            "authorisation_reference": target.authorisation_reference,
        } if target else None,
        "summary": {
            "findings_total": len(findings),
            "by_severity": {level: sum(1 for item in findings if item.severity == level)
                            for level in ("critical", "high", "medium", "low", "info")},
            "evidence_total": len(evidence),
            "note": "Passive/source-review records only. This report does not imply active probing or exploit verification.",
        },
        "findings": [finding_to_dict(item) for item in findings],
        "evidence": [{
            "id": item.id, "finding_id": item.finding_id, "kind": item.kind,
            "title": item.title, "source_label": item.source_label,
            "content": item.content_redacted,
            "created_at": item.created_at.isoformat() if item.created_at else None,
        } for item in evidence],
    }
    if format == "json":
        return report
    if format == "pdf":
        from xml.sax.saxutils import escape
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether

        buffer = BytesIO()
        document = SimpleDocTemplate(
            buffer, pagesize=A4, rightMargin=17 * mm, leftMargin=17 * mm,
            topMargin=18 * mm, bottomMargin=18 * mm,
            title="SQLGuard AI Security Assessment Report", author="SQLGuard AI",
        )
        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle(
            name="SGSmall", parent=styles["BodyText"], fontSize=8,
            leading=10, textColor=colors.HexColor("#334155"),
        ))
        styles.add(ParagraphStyle(
            name="SGSection", parent=styles["Heading2"],
            textColor=colors.HexColor("#0f766e"), spaceBefore=12, spaceAfter=7,
        ))
        story = [
            Paragraph("SQLGuard AI", styles["Title"]),
            Paragraph("Security Assessment Report", styles["Heading2"]),
            Paragraph("Generated: " + escape(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")), styles["SGSmall"]),
            Spacer(1, 8), Paragraph("Executive summary", styles["SGSection"]),
        ]
        summary_rows = [
            ["Target", escape(target.name if target else "Unknown target")],
            ["Hostname", escape(target.hostname if target else "Unavailable")],
            ["Environment", escape(target.environment if target else "Unknown")],
            ["Authorisation reference", escape(target.authorisation_reference if target else "Unavailable")],
            ["Assessment ID", escape(assessment.id)],
            ["Assessment status", escape(assessment.status)],
            ["Assessment mode", escape(assessment.mode)],
            ["Module", escape(assessment.module)],
            ["Findings", str(len(findings))],
            ["Evidence records", str(len(evidence))],
        ]
        summary_table = Table(summary_rows, colWidths=[48 * mm, 118 * mm], hAlign="LEFT")
        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
            ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.extend([summary_table, Paragraph("Severity distribution", styles["SGSection"])])
        severity_data = [
            ["Critical", "High", "Medium", "Low", "Info"],
            [str(report["summary"]["by_severity"][level]) for level in ("critical", "high", "medium", "low", "info")],
        ]
        severity_table = Table(severity_data, colWidths=[33.2 * mm] * 5)
        severity_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f766e")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ]))
        story.extend([severity_table, Paragraph("Findings and recommendations", styles["SGSection"])])
        if not findings:
            story.append(Paragraph("No findings are recorded for this assessment.", styles["BodyText"]))
        for index, item in enumerate(findings, start=1):
            detail_rows = [
                [Paragraph("<b>Severity</b>", styles["SGSmall"]), Paragraph(escape(str(item.severity)), styles["SGSmall"]),
                 Paragraph("<b>Status</b>", styles["SGSmall"]), Paragraph(escape(str(item.status)), styles["SGSmall"])],
                [Paragraph("<b>Rule / CWE</b>", styles["SGSmall"]), Paragraph(escape(str(item.rule_id or "")) + " / " + escape(str(item.cwe or "")), styles["SGSmall"]),
                 Paragraph("<b>Module</b>", styles["SGSmall"]), Paragraph(escape(str(item.module or "")), styles["SGSmall"])],
                [Paragraph("<b>Location</b>", styles["SGSmall"]), Paragraph(escape(str(item.filename or "")) + (":" + str(item.line) if item.line else ""), styles["SGSmall"]), "", ""],
                [Paragraph("<b>Evidence</b>", styles["SGSmall"]), Paragraph(escape(str(item.evidence or ""))[:1800], styles["SGSmall"]), "", ""],
                [Paragraph("<b>Recommendation</b>", styles["SGSmall"]), Paragraph(escape(str(item.remediation or "Review and remediate using parameterised queries."))[:1800], styles["SGSmall"]), "", ""],
            ]
            detail = Table(detail_rows, colWidths=[25 * mm, 58 * mm, 25 * mm, 58 * mm])
            detail.setStyle(TableStyle([
                ("SPAN", (1, 2), (3, 2)), ("SPAN", (1, 3), (3, 3)), ("SPAN", (1, 4), (3, 4)),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
                ("BACKGROUND", (2, 0), (2, 1), colors.HexColor("#e2e8f0")),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]))
            story.append(KeepTogether([
                Paragraph(str(index) + ". " + escape(str(item.title or "Untitled finding")), styles["Heading3"]),
                detail, Spacer(1, 8),
            ]))
        story.append(Paragraph(
            "<b>Scope and limitations:</b> This report contains passive/source-review records only. "
            "It does not imply active probing, exploit verification, complete application coverage, "
            "or proof that unreported vulnerabilities are absent. Evidence redaction is pattern-based "
            "and is not guaranteed to remove every secret or personal data item.",
            styles["SGSmall"],
        ))
        def add_page_number(canvas, doc):
            canvas.saveState()
            canvas.setFont("Helvetica", 8)
            canvas.setFillColor(colors.HexColor("#64748b"))
            canvas.drawString(17 * mm, 10 * mm, "SQLGuard AI · Confidential workspace report")
            canvas.drawRightString(A4[0] - 17 * mm, 10 * mm, "Page " + str(doc.page))
            canvas.restoreState()
        document.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)
        return Response(
            content=buffer.getvalue(), media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="sqlguard-assessment-' + assessment.id + '.pdf"'},
        )
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["record_type", "id", "severity", "status", "title", "module", "filename", "line", "cwe", "content"])
    for item in findings:
        writer.writerow(["finding", item.id, item.severity, item.status, item.title,
                         item.module, item.filename, item.line, item.cwe, item.evidence])
    for item in evidence:
        writer.writerow(["evidence", item.id, "", "", item.title, "", item.source_label or "", "", "", item.content_redacted])
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sqlguard-assessment-' + assessment.id + '.csv"'},
    )


@app.post("/api/v2/reviews/source", status_code=201)
def create_source_review_v2(
    payload: SourceReviewIn,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    require_role(context, "owner", "admin", "analyst")
    target = db.scalar(select(Target).where(
        Target.id == payload.target_id,
        Target.workspace_id == context["workspace_id"],
    ))
    if not target:
        raise HTTPException(404, "Target not found in this workspace")
    results = review_source(payload.source, payload.filename, payload.module)
    assessment = Assessment(
        id=str(uuid.uuid4()),
        workspace_id=context["workspace_id"],
        target_id=target.id,
        requested_by=context["user"].id,
        mode="source_review",
        module=payload.module,
        status="completed",
        created_at=datetime.now(timezone.utc),
    )
    db.add(assessment)
    db.flush()
    for item in results:
            db.add(Finding(
                id=item["id"],
                workspace_id=context["workspace_id"],
                assessment_id=assessment.id,
                target_id=target.id,
                rule_id=item["rule_id"],
                title=item["title"],
                severity=item["severity"],
                confidence=item["confidence"],
                category=item["category"],
                cwe=item["cwe"],
                module=item["module"],
                filename=item["filename"],
                line=item["line"],
                evidence=item["evidence"],
                remediation=item["remediation"],
                status="open",
            ))
            db.add(FindingEvent(
                id=str(uuid.uuid4()),
                workspace_id=context["workspace_id"],
                finding_id=item["id"],
                actor_user_id=context["user"].id,
                event_type="created",
                previous_status=None,
                new_status="open",
                note="Finding created by passive source review.",
                created_at=datetime.now(timezone.utc),
            ))
    record_audit(db, context, "source_review_completed", "target", target.id, {"filename": payload.filename, "findings_count": len(results)})
    db.commit()
    return {
        "target_id": target.id,
        "filename": payload.filename,
        "module": payload.module,
        "status": "completed",
        "findings_count": len(results),
        "findings": results,
        "message": "Passive source-pattern review completed. Source was treated as text and never executed.",
        "analysis_engine": {
            "version": "2",
            "techniques": ["single-line pattern matching", "bounded multiline query-expression matching", "bounded lexical source-to-sink heuristic"],
            "limitations": "Static lexical analysis only. It does not parse full language grammars, resolve aliases, follow interprocedural data flow, or prove exploitability. Findings require human review.",
        },
    }


@app.get("/api/v2/analytics/regression")
def source_review_regression_v2(
    limit: int = Query(default=100, ge=1, le=500),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Compare the two latest passive source reviews per target and module."""
    assessments = db.scalars(
        select(Assessment).where(
            Assessment.workspace_id == context["workspace_id"],
            Assessment.mode == "source_review",
            Assessment.status == "completed",
        ).order_by(Assessment.created_at.desc(), Assessment.id.desc()).limit(1000)
    ).all()
    grouped = {}
    for assessment in assessments:
        grouped.setdefault((assessment.target_id, assessment.module), []).append(assessment)
    comparisons = []
    for (target_id, module), history in grouped.items():
        if len(history) < 2:
            continue
        latest, previous = history[0], history[1]
        latest_findings = db.scalars(select(Finding).where(
            Finding.workspace_id == context["workspace_id"],
            Finding.assessment_id == latest.id,
        )).all()
        previous_findings = db.scalars(select(Finding).where(
            Finding.workspace_id == context["workspace_id"],
            Finding.assessment_id == previous.id,
        )).all()
        def fingerprint(item):
            return (item.rule_id, item.filename)
        latest_keys = {fingerprint(item) for item in latest_findings}
        previous_keys = {fingerprint(item) for item in previous_findings}
        introduced = sorted(latest_keys - previous_keys)
        no_longer_observed = sorted(previous_keys - latest_keys)
        persisted = sorted(latest_keys & previous_keys)
        target = db.get(Target, target_id)
        comparisons.append({
            "target_id": target_id,
            "target_name": target.name if target else "Unknown target",
            "module": module,
            "latest_assessment_id": latest.id,
            "latest_assessment_at": latest.created_at.isoformat() if latest.created_at else None,
            "previous_assessment_id": previous.id,
            "previous_assessment_at": previous.created_at.isoformat() if previous.created_at else None,
            "latest_findings_count": len(latest_findings),
            "previous_findings_count": len(previous_findings),
            "newly_observed_patterns": [{"rule_id": rule, "filename": filename} for rule, filename in introduced],
            "patterns_still_observed": [{"rule_id": rule, "filename": filename} for rule, filename in persisted],
            "patterns_not_observed_in_latest_review": [{"rule_id": rule, "filename": filename} for rule, filename in no_longer_observed],
            "review_result": "regression_detected" if introduced else "patterns_persist" if persisted else "no_known_patterns_observed",
        })
    comparisons.sort(key=lambda item: (
        item["review_result"] != "regression_detected",
        item["target_name"].lower(), item["module"],
    ))
    return {
        "comparisons_total": len(comparisons),
        "regressions_detected": sum(1 for item in comparisons if item["review_result"] == "regression_detected"),
        "comparisons": comparisons[:limit],
        "fingerprint_definition": "Exact rule ID plus filename within the same target and module. Line number is intentionally excluded so shifted code lines can still match; this is not semantic code matching.",
        "limitations": "Compares only the two most recent completed passive source reviews per target/module. A pattern not observed in the latest submitted snippet is not proof that the vulnerability is fixed: the snippet may be incomplete or the code may have moved. This endpoint never changes finding status or remediation verification.",
    }


@app.get("/api/v2/findings")
def list_findings_v2(
    target_id: str | None = None,
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low|info)$"),
    status: str | None = Query(default=None, pattern="^(open|confirmed|false_positive|resolved)$"),
    module: str | None = Query(default=None, pattern="^(general|sportsbook|casino|player_management|wallet|payments|bonus_engine|backoffice|api)$"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    filters = [Finding.workspace_id == context["workspace_id"]]
    if target_id:
        filters.append(Finding.target_id == target_id)
    if severity:
        filters.append(Finding.severity == severity)
    if status:
        filters.append(Finding.status == status)
    if module:
        filters.append(Finding.module == module)
    total = db.scalar(select(func.count()).select_from(Finding).where(*filters)) or 0
    rows = db.scalars(select(Finding).where(*filters).order_by(Finding.created_at.desc()).limit(limit).offset(offset)).all()
    return {"items": [finding_to_dict(item) for item in rows], "total": total, "limit": limit, "offset": offset}


@app.patch("/api/v2/findings/{finding_id}")
def update_finding_status_v2(
    finding_id: str,
    payload: FindingStatusIn,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    require_role(context, "owner", "admin", "analyst")
    finding = db.scalar(select(Finding).where(
        Finding.id == finding_id,
        Finding.workspace_id == context["workspace_id"],
    ))
    if not finding:
        raise HTTPException(404, "Finding not found")
    previous = finding.status
    if previous != payload.status:
        finding.status = payload.status
        finding.updated_at = datetime.now(timezone.utc)
        db.add(FindingEvent(
            id=str(uuid.uuid4()),
            workspace_id=context["workspace_id"],
            finding_id=finding.id,
            actor_user_id=context["user"].id,
            event_type="status_changed",
            previous_status=previous,
            new_status=payload.status,
            note=payload.note.strip() if payload.note and payload.note.strip() else None,
            created_at=datetime.now(timezone.utc),
        ))
        record_audit(db, context, "finding_status_changed:" + previous + "_to_" + payload.status, "finding", finding.id)
        db.commit()
        db.refresh(finding)
    return finding_to_dict(finding)


@app.get("/api/v2/findings/{finding_id}/history")
def finding_history_v2(
    finding_id: str,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Return append-only lifecycle events for one finding in the active workspace."""
    finding = db.scalar(select(Finding).where(
        Finding.id == finding_id,
        Finding.workspace_id == context["workspace_id"],
    ))
    if finding is None:
        raise HTTPException(404, "Finding not found")
    events = db.scalars(
        select(FindingEvent).where(
            FindingEvent.finding_id == finding_id,
            FindingEvent.workspace_id == context["workspace_id"],
        ).order_by(FindingEvent.created_at.asc(), FindingEvent.id.asc())
    ).all()
    return {"finding_id": finding_id, "items": [{
        "id": event.id,
        "event_type": event.event_type,
        "previous_status": event.previous_status,
        "new_status": event.new_status,
        "note": event.note,
        "actor_user_id": event.actor_user_id,
        "created_at": event.created_at.isoformat() if event.created_at else None,
    } for event in events], "total": len(events)}



def remediation_to_dict(item: FindingRemediation) -> dict[str, Any]:
    return {
        "id": item.id,
        "finding_id": item.finding_id,
        "assigned_to_user_id": item.assigned_to_user_id,
        "due_date": item.due_date.isoformat() if item.due_date else None,
        "status": item.status,
        "notes": item.notes,
        "updated_by_user_id": item.updated_by_user_id,
        "created_at": item.created_at.isoformat() if item.created_at else None,
        "updated_at": item.updated_at.isoformat() if item.updated_at else None,
        "verification_note": "Verified is a human review disposition; it does not automatically prove the issue is fixed.",
    }


@app.get("/api/v2/findings/{finding_id}/remediation")
def get_finding_remediation_v2(
    finding_id: str,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    finding = db.scalar(select(Finding).where(
        Finding.id == finding_id,
        Finding.workspace_id == context["workspace_id"],
    ))
    if finding is None:
        raise HTTPException(404, "Finding not found")
    item = db.scalar(select(FindingRemediation).where(
        FindingRemediation.finding_id == finding_id,
        FindingRemediation.workspace_id == context["workspace_id"],
    ))
    return remediation_to_dict(item) if item else {"finding_id": finding_id, "status": "not_planned"}


@app.put("/api/v2/findings/{finding_id}/remediation")
def upsert_finding_remediation_v2(
    finding_id: str,
    payload: FindingRemediationIn,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    require_role(context, "owner", "admin", "analyst")
    finding = db.scalar(select(Finding).where(
        Finding.id == finding_id,
        Finding.workspace_id == context["workspace_id"],
    ))
    if finding is None:
        raise HTTPException(404, "Finding not found")
    if payload.assigned_to_user_id:
        member = db.scalar(select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == context["workspace_id"],
            WorkspaceMember.user_id == payload.assigned_to_user_id,
        ))
        if member is None:
            raise HTTPException(422, "Assignee must be an active member of this workspace")
    if payload.status in {"verified", "rejected"}:
        require_role(context, "owner", "admin")
    item = db.scalar(select(FindingRemediation).where(
        FindingRemediation.finding_id == finding_id,
        FindingRemediation.workspace_id == context["workspace_id"],
    ))
    now = datetime.now(timezone.utc)
    clean_notes = payload.notes.strip() if payload.notes and payload.notes.strip() else None
    previous = None if item is None else {
        "assigned_to_user_id": item.assigned_to_user_id,
        "due_date": item.due_date.isoformat() if item.due_date else None,
        "status": item.status,
        "notes": item.notes,
    }
    current = {
        "assigned_to_user_id": payload.assigned_to_user_id,
        "due_date": payload.due_date.isoformat() if payload.due_date else None,
        "status": payload.status,
        "notes": clean_notes,
    }
    changed = previous is None or previous != current
    if item is None:
        item = FindingRemediation(
            id=str(uuid.uuid4()),
            workspace_id=context["workspace_id"],
            finding_id=finding_id,
            updated_by_user_id=context["user"].id,
            created_at=now,
        )
        db.add(item)
    item.assigned_to_user_id = payload.assigned_to_user_id
    item.due_date = payload.due_date
    item.status = payload.status
    item.notes = clean_notes
    item.updated_by_user_id = context["user"].id
    item.updated_at = now
    if changed:
        db.add(FindingRemediationEvent(
            id=str(uuid.uuid4()),
            workspace_id=context["workspace_id"],
            finding_id=finding_id,
            actor_user_id=context["user"].id,
            event_type="created" if previous is None else "updated",
            previous_values=previous,
            new_values=current,
            created_at=now,
        ))
        record_audit(db, context, "finding_remediation_updated", "finding", finding_id, {
            "status": payload.status,
            "assigned": bool(payload.assigned_to_user_id),
            "has_due_date": payload.due_date is not None,
        })
    db.commit()
    db.refresh(item)
    return remediation_to_dict(item)


@app.get("/api/v2/findings/{finding_id}/remediation/history")
def get_finding_remediation_history_v2(
    finding_id: str,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    finding = db.scalar(select(Finding).where(
        Finding.id == finding_id,
        Finding.workspace_id == context["workspace_id"],
    ))
    if finding is None:
        raise HTTPException(404, "Finding not found")
    events = db.scalars(select(FindingRemediationEvent).where(
        FindingRemediationEvent.finding_id == finding_id,
        FindingRemediationEvent.workspace_id == context["workspace_id"],
    ).order_by(FindingRemediationEvent.created_at.asc(), FindingRemediationEvent.id.asc())).all()
    return {
        "finding_id": finding_id,
        "items": [{
            "id": event.id,
            "event_type": event.event_type,
            "previous_values": event.previous_values,
            "new_values": event.new_values,
            "actor_user_id": event.actor_user_id,
            "created_at": event.created_at.isoformat() if event.created_at else None,
        } for event in events],
        "total": len(events),
    }


@app.get("/api/v2/analytics/overview")
def analytics_overview_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Workspace-level inventory and transparent heuristic prioritisation metrics."""
    workspace_id = context["workspace_id"]
    finding_rows = db.execute(
        select(Finding.severity, Finding.status, Finding.confidence, func.count(Finding.id))
        .where(Finding.workspace_id == workspace_id)
        .group_by(Finding.severity, Finding.status, Finding.confidence)
    ).all()
    severity = {key: 0 for key in ("critical", "high", "medium", "low", "info")}
    status = {key: 0 for key in ("open", "confirmed", "false_positive", "resolved")}
    confidence = {key: 0 for key in ("high", "medium", "low")}
    total_findings = 0
    risk_weights = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 0}
    confidence_weights = {"high": 1.0, "medium": 0.75, "low": 0.5}
    risk_points = 0.0
    for level, state, certainty, count in finding_rows:
        severity[level] += count
        status[state] += count
        confidence[certainty] += count
        total_findings += count
        if state in {"open", "confirmed"}:
            risk_points += risk_weights[level] * confidence_weights[certainty] * count

    module_rows = db.execute(
        select(Finding.module, func.count(Finding.id))
        .where(Finding.workspace_id == workspace_id)
        .group_by(Finding.module)
        .order_by(func.count(Finding.id).desc(), Finding.module.asc())
    ).all()
    assessment_rows = db.execute(
        select(Assessment.status, func.count(Assessment.id))
        .where(Assessment.workspace_id == workspace_id)
        .group_by(Assessment.status)
    ).all()
    assessment_status = {key: count for key, count in assessment_rows}
    total_assessments = sum(assessment_status.values())
    source_review_count = db.scalar(
        select(func.count(Assessment.id)).where(
            Assessment.workspace_id == workspace_id,
            Assessment.mode == "source_review",
        )
    ) or 0
    target_count = db.scalar(
        select(func.count(Target.id)).where(Target.workspace_id == workspace_id)
    ) or 0
    evidence_count = db.scalar(
        select(func.count(EvidenceRecord.id)).where(EvidenceRecord.workspace_id == workspace_id)
    ) or 0

    return {
        "workspace": {
            "targets": target_count,
            "assessments_total": total_assessments,
            "source_reviews_total": source_review_count,
            "evidence_records_total": evidence_count,
        },
        "findings": {
            "total": total_findings,
            "by_severity": severity,
            "by_status": status,
            "by_confidence": confidence,
            "by_module": {module: count for module, count in module_rows},
            "active_total": status["open"] + status["confirmed"],
        },
        "assessment_status": {
            "queued": assessment_status.get("queued", 0),
            "running": assessment_status.get("running", 0),
            "completed": assessment_status.get("completed", 0),
            "failed": assessment_status.get("failed", 0),
            "cancelled": assessment_status.get("cancelled", 0),
        },
        "prioritisation": {
            "risk_points": round(risk_points, 2),
            "formula": "Active findings only: severity weight (critical 10, high 7, medium 4, low 2, info 0) × confidence factor (high 1.0, medium 0.75, low 0.5).",
            "warning": "Heuristic triage indicator only; not CVSS, exploitability proof, or a compliance score.",
        },
    }


@app.get("/api/v2/analytics/remediation")
def remediation_analytics_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Current-state remediation SLA metrics; historical durations are not inferred."""
    today = datetime.now(timezone.utc).date()
    due_soon_date = today + timedelta(days=7)
    rows = db.scalars(select(FindingRemediation).where(
        FindingRemediation.workspace_id == context["workspace_id"]
    )).all()
    counts = {key: 0 for key in ("planned", "in_progress", "submitted", "verified", "rejected")}
    overdue = due_soon = unassigned = active = 0
    overdue_items = []
    for item in rows:
        counts[item.status] = counts.get(item.status, 0) + 1
        is_open_plan = item.status in {"planned", "in_progress", "submitted"}
        if not is_open_plan:
            continue
        active += 1
        if item.assigned_to_user_id is None:
            unassigned += 1
        if item.due_date and item.due_date < today:
            overdue += 1
            overdue_items.append({
                "finding_id": item.finding_id,
                "status": item.status,
                "due_date": item.due_date.isoformat(),
                "assigned_to_user_id": item.assigned_to_user_id,
            })
        elif item.due_date and today <= item.due_date <= due_soon_date:
            due_soon += 1
    total = len(rows)
    decided = counts["verified"] + counts["rejected"]
    return {
        "as_of_date": today.isoformat(),
        "due_soon_window_days": 7,
        "plans_total": total,
        "active_plans": active,
        "by_status": counts,
        "overdue_active": overdue,
        "due_within_7_days_active": due_soon,
        "unassigned_active": unassigned,
        "decision_rate_percent": round((decided / total) * 100, 1) if total else 0.0,
        "overdue_items": overdue_items[:50],
        "limitations": "Current-state counts only. No historical time-in-status, SLA breach duration, or remediation effectiveness is inferred.",
    }


@app.get("/api/v2/analytics/trends")
def analytics_trends_v2(
    days: int = Query(default=30, ge=7, le=180),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Weekly creation trends for assessments/findings; status counts are current snapshots."""
    today = datetime.now(timezone.utc).date()
    start_date = today - timedelta(days=days - 1)
    bucket_count = ((days - 1) // 7) + 1
    buckets = []
    for index in range(bucket_count):
        bucket_start = start_date + timedelta(days=index * 7)
        bucket_end = min(bucket_start + timedelta(days=6), today)
        buckets.append({
            "start_date": bucket_start.isoformat(),
            "end_date": bucket_end.isoformat(),
            "assessments_created": 0,
            "findings_created": 0,
        })

    assessments = db.scalars(select(Assessment).where(
        Assessment.workspace_id == context["workspace_id"],
        Assessment.created_at >= datetime.combine(start_date, datetime.min.time(), tzinfo=timezone.utc),
    )).all()
    current_status = {key: 0 for key in ("queued", "running", "completed", "failed", "cancelled")}
    for item in assessments:
        current_status[item.status] = current_status.get(item.status, 0) + 1
        created = item.created_at.date() if item.created_at else None
        if created and created >= start_date:
            index = min((created - start_date).days // 7, bucket_count - 1)
            buckets[index]["assessments_created"] += 1

    findings = db.scalars(select(Finding).where(
        Finding.workspace_id == context["workspace_id"],
        Finding.created_at >= datetime.combine(start_date, datetime.min.time(), tzinfo=timezone.utc),
    )).all()
    for item in findings:
        created = item.created_at.date() if item.created_at else None
        if created and created >= start_date:
            index = min((created - start_date).days // 7, bucket_count - 1)
            buckets[index]["findings_created"] += 1

    return {
        "window_days": days,
        "start_date": start_date.isoformat(),
        "end_date": today.isoformat(),
        "weekly": buckets,
        "assessments_current_status": current_status,
        "totals": {
            "assessments_created": len(assessments),
            "findings_created": len(findings),
        },
        "limitations": "Buckets represent record creation dates. Assessment status counts are current snapshots, not historical status-at-week-end. Findings are counted by finding creation date.",
    }


@app.get("/api/v2/internal/cron/posture-snapshots")
def scheduled_posture_snapshots_v2(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
):
    """Vercel Cron entry point. Requires CRON_SECRET and stores one snapshot per workspace."""
    cron_secret = os.getenv("CRON_SECRET", "")
    if not cron_secret or credentials is None or not secrets.compare_digest(credentials.credentials, cron_secret):
        raise HTTPException(status_code=401, detail="Invalid cron authorization")
    workspaces = db.scalars(select(Workspace).order_by(Workspace.id.asc())).all()
    captured = []
    today = datetime.now(timezone.utc).date()
    severity_points = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 0}
    confidence_factor = {"high": 1.0, "medium": 0.75, "low": 0.5}
    for workspace in workspaces:
        workspace_id = workspace.id
        targets_total = db.scalar(select(func.count(Target.id)).where(Target.workspace_id == workspace_id)) or 0
        assessments_total = db.scalar(select(func.count(Assessment.id)).where(Assessment.workspace_id == workspace_id)) or 0
        findings = db.execute(
            select(Finding.severity, Finding.confidence, Finding.status)
            .where(Finding.workspace_id == workspace_id)
        ).all()
        severity_counts = {key: 0 for key in ("critical", "high", "medium", "low", "info")}
        active_counts = {key: 0 for key in ("critical", "high", "medium", "low", "info")}
        risk_points = 0.0
        active_total = 0
        for severity, confidence, status in findings:
            key = severity if severity in severity_counts else "info"
            severity_counts[key] += 1
            if status in {"open", "confirmed"}:
                active_total += 1
                active_counts[key] += 1
                risk_points += severity_points.get(severity, 0) * confidence_factor.get(confidence, 0.5)
        plans = db.execute(
            select(FindingRemediation.status, FindingRemediation.due_date)
            .where(FindingRemediation.workspace_id == workspace_id)
        ).all()
        plan_counts = {key: 0 for key in ("planned", "in_progress", "submitted", "verified", "rejected")}
        overdue = 0
        for status, due_date in plans:
            plan_counts[status] = plan_counts.get(status, 0) + 1
            if status in {"planned", "in_progress", "submitted"} and due_date and due_date < today:
                overdue += 1
        metrics = {
            "targets_total": targets_total, "assessments_total": assessments_total,
            "findings_total": len(findings), "active_findings_total": active_total,
            "severity_counts": severity_counts, "active_by_severity": active_counts,
            "risk_points": round(risk_points, 2), "remediation_plans_total": len(plans),
            "remediation_by_status": plan_counts, "overdue_active_remediation": overdue,
            "capture_source": "scheduled_cron",
            "methodology": "Heuristic risk points: critical=10, high=7, medium=4, low=2, info=0 multiplied by confidence high=1.0, medium=0.75, low=0.5. Only open/confirmed findings contribute.",
        }
        snapshot = SecurityPostureSnapshot(
            id=str(uuid.uuid4()), workspace_id=workspace_id,
            captured_by_user_id=None, captured_at=datetime.now(timezone.utc),
            metrics=metrics,
        )
        db.add(snapshot)
        db.flush()
        captured.append({"workspace_id": workspace_id, "snapshot_id": snapshot.id})
        # Evaluate the new scheduled snapshot against the prior baseline and persist review alerts.
        monitoring = security_monitoring_v2(context={"workspace_id": workspace_id}, db=db)
        if monitoring.get("baseline_available"):
            previous_id = monitoring["previous_snapshot"]["id"]
            latest_id = monitoring["latest_snapshot"]["id"]
            for item in monitoring.get("alerts", []):
                if item.get("code") == "NO_RISK_INCREASE_DETECTED":
                    continue
                fingerprint = f'{item["code"]}:{previous_id}:{latest_id}'
                existing = db.scalar(select(SecurityAlert).where(
                    SecurityAlert.workspace_id == workspace_id,
                    SecurityAlert.fingerprint == fingerprint,
                ))
                if existing is None:
                    alert = SecurityAlert(
                        id=str(uuid.uuid4()), workspace_id=workspace_id,
                        fingerprint=fingerprint, code=item["code"],
                        severity=item["severity"], message=item["message"],
                        status="open", occurrences=1,
                        first_seen_at=datetime.now(timezone.utc),
                        last_seen_at=datetime.now(timezone.utc),
                    )
                    db.add(alert)
                    _queue_alert_notifications(db, alert, workspace_id)
    db.commit()
    return {"workspaces_processed": len(captured), "snapshots_created": len(captured), "alerts_evaluated": max(0, len(captured)), "snapshots": captured}


@app.get("/api/v2/internal/cron/notification-deliveries")
def scheduled_notification_delivery_v2(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
):
    """Dispatch a bounded batch of queued notifications using server-side provider secrets."""
    cron_secret = os.getenv("CRON_SECRET", "")
    if not cron_secret or credentials is None or not secrets.compare_digest(credentials.credentials, cron_secret):
        raise HTTPException(status_code=401, detail="Invalid cron authorization")
    from notifications.dispatcher import dispatch_pending
    try:
        return dispatch_pending(db, limit=20)
    except Exception:
        db.rollback()
        raise HTTPException(status_code=503, detail="Notification delivery batch failed")


@app.post("/api/v2/analytics/snapshots", status_code=201)
def create_posture_snapshot_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Capture a point-in-time workspace security posture record."""
    require_role(context, "owner", "admin")
    workspace_id = context["workspace_id"]
    targets_total = db.scalar(select(func.count(Target.id)).where(Target.workspace_id == workspace_id)) or 0
    assessments_total = db.scalar(select(func.count(Assessment.id)).where(Assessment.workspace_id == workspace_id)) or 0
    findings = db.execute(
        select(Finding.severity, Finding.confidence, Finding.status)
        .where(Finding.workspace_id == workspace_id)
    ).all()
    severity_counts = {key: 0 for key in ("critical", "high", "medium", "low", "info")}
    active_counts = {key: 0 for key in ("critical", "high", "medium", "low", "info")}
    severity_points = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 0}
    confidence_factor = {"high": 1.0, "medium": 0.75, "low": 0.5}
    risk_points = 0.0
    active_total = 0
    for severity, confidence, status in findings:
        key = severity if severity in severity_counts else "info"
        severity_counts[key] += 1
        if status in {"open", "confirmed"}:
            active_total += 1
            active_counts[key] += 1
            risk_points += severity_points.get(severity, 0) * confidence_factor.get(confidence, 0.5)
    remediation_rows = db.execute(
        select(FindingRemediation.status, FindingRemediation.due_date)
        .where(FindingRemediation.workspace_id == workspace_id)
    ).all()
    remediation_by_status = {key: 0 for key in ("planned", "in_progress", "submitted", "verified", "rejected")}
    today = datetime.now(timezone.utc).date()
    overdue_active = 0
    for status, due_date in remediation_rows:
        remediation_by_status[status] = remediation_by_status.get(status, 0) + 1
        if status in {"planned", "in_progress", "submitted"} and due_date and due_date < today:
            overdue_active += 1
    metrics = {
        "targets_total": targets_total,
        "assessments_total": assessments_total,
        "findings_total": len(findings),
        "active_findings_total": active_total,
        "severity_counts": severity_counts,
        "active_by_severity": active_counts,
        "risk_points": round(risk_points, 2),
        "remediation_plans_total": len(remediation_rows),
        "remediation_by_status": remediation_by_status,
        "overdue_active_remediation": overdue_active,
        "methodology": "Risk points use severity weights critical=10, high=7, medium=4, low=2, info=0 multiplied by confidence high=1.0, medium=0.75, low=0.5. Only open/confirmed findings contribute.",
    }
    snapshot = SecurityPostureSnapshot(
        id=str(uuid.uuid4()),
        workspace_id=workspace_id,
        captured_by_user_id=context["user"].id,
        captured_at=datetime.now(timezone.utc),
        metrics=metrics,
    )
    db.add(snapshot)
    record_audit(db, context, "analytics.snapshot_created", "security_posture_snapshot", snapshot.id, {
        "active_findings_total": active_total, "risk_points": round(risk_points, 2),
    })
    db.commit()
    db.refresh(snapshot)
    return {
        "id": snapshot.id,
        "workspace_id": workspace_id,
        "captured_at": snapshot.captured_at.isoformat() if snapshot.captured_at else None,
        "metrics": snapshot.metrics,
    }


@app.get("/api/v2/analytics/snapshots")
def list_posture_snapshots_v2(
    days: int = Query(default=365, ge=1, le=730),
    limit: int = Query(default=100, ge=1, le=500),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Return saved workspace posture snapshots in chronological order."""
    start = datetime.now(timezone.utc) - timedelta(days=days)
    rows = db.scalars(
        select(SecurityPostureSnapshot)
        .where(
            SecurityPostureSnapshot.workspace_id == context["workspace_id"],
            SecurityPostureSnapshot.captured_at >= start,
        )
        .order_by(SecurityPostureSnapshot.captured_at.asc(), SecurityPostureSnapshot.id.asc())
        .limit(limit)
    ).all()
    return {
        "window_days": days,
        "snapshots_total": len(rows),
        "snapshots": [{
            "id": item.id,
            "captured_at": item.captured_at.isoformat() if item.captured_at else None,
            "metrics": item.metrics,
        } for item in rows],
        "limitations": "Snapshots begin only when explicitly captured after this feature is deployed. Historical posture before the first snapshot cannot be reconstructed. Changes between snapshots are not continuous monitoring.",
    }


@app.get("/api/v2/analytics/monitoring")
def security_monitoring_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Compare the two newest captured snapshots and surface review alerts."""
    rows = db.scalars(
        select(SecurityPostureSnapshot)
        .where(SecurityPostureSnapshot.workspace_id == context["workspace_id"])
        .order_by(SecurityPostureSnapshot.captured_at.desc(), SecurityPostureSnapshot.id.desc())
        .limit(2)
    ).all()
    if not rows:
        return {
            "baseline_available": False,
            "snapshots_compared": 0,
            "alerts": [],
            "message": "Capture an initial security posture snapshot to establish a monitoring baseline.",
            "limitations": "This endpoint compares manually captured snapshots only. It does not run scheduled scans, continuously monitor targets, or send notifications.",
        }
    latest = rows[0]
    previous = rows[1] if len(rows) > 1 else None
    current_metrics = latest.metrics or {}
    previous_metrics = previous.metrics or {} if previous else {}
    current_active = current_metrics.get("active_by_severity", {})
    previous_active = previous_metrics.get("active_by_severity", {})
    keys = ("critical", "high", "medium", "low", "info")
    delta = {
        "risk_points": round(float(current_metrics.get("risk_points", 0)) - float(previous_metrics.get("risk_points", 0)), 2) if previous else None,
        "active_findings_total": int(current_metrics.get("active_findings_total", 0)) - int(previous_metrics.get("active_findings_total", 0)) if previous else None,
        "overdue_active_remediation": int(current_metrics.get("overdue_active_remediation", 0)) - int(previous_metrics.get("overdue_active_remediation", 0)) if previous else None,
        "active_by_severity": {
            key: int(current_active.get(key, 0)) - int(previous_active.get(key, 0))
            for key in keys
        } if previous else None,
    }
    alerts = []
    if previous:
        if delta["risk_points"] > 0:
            alerts.append({"severity": "warning", "code": "RISK_SCORE_INCREASED", "message": f"Heuristic risk points increased by {delta['risk_points']} since the previous snapshot."})
        if delta["active_by_severity"]["critical"] > 0:
            alerts.append({"severity": "critical", "code": "CRITICAL_FINDINGS_INCREASED", "message": f"Critical active findings increased by {delta['active_by_severity']['critical']}."})
        if delta["active_by_severity"]["high"] > 0:
            alerts.append({"severity": "warning", "code": "HIGH_FINDINGS_INCREASED", "message": f"High active findings increased by {delta['active_by_severity']['high']}."})
        if delta["overdue_active_remediation"] > 0:
            alerts.append({"severity": "warning", "code": "OVERDUE_REMEDIATION_INCREASED", "message": f"Overdue active remediation plans increased by {delta['overdue_active_remediation']}."})
        if not alerts and delta["risk_points"] <= 0 and delta["active_findings_total"] <= 0:
            alerts.append({"severity": "success", "code": "NO_RISK_INCREASE_DETECTED", "message": "No increase in heuristic risk points or active finding count was detected between these snapshots."})
    return {
        "baseline_available": previous is not None,
        "snapshots_compared": 2 if previous else 1,
        "latest_snapshot": {"id": latest.id, "captured_at": latest.captured_at.isoformat() if latest.captured_at else None, "metrics": current_metrics},
        "previous_snapshot": {"id": previous.id, "captured_at": previous.captured_at.isoformat() if previous and previous.captured_at else None, "metrics": previous_metrics} if previous else None,
        "delta": delta,
        "alerts": alerts,
        "limitations": "Alerts are generated only when this endpoint is requested and compare the two most recent manual snapshots. They are not scheduled notifications or continuous monitoring. A lower score does not prove remediation effectiveness, and unchanged metrics do not prove a target is secure.",
    }


@app.post("/api/v2/alerts/evaluate")
def evaluate_security_alerts_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Persist alerts from the latest snapshot comparison; repeated evaluations are deduplicated."""
    monitoring = security_monitoring_v2(context=context, db=db)
    if not monitoring.get("baseline_available"):
        return {"created": 0, "updated": 0, "alerts": [], "message": "A second posture snapshot is required before alerts can be evaluated."}
    latest_id = monitoring["latest_snapshot"]["id"]
    previous_id = monitoring["previous_snapshot"]["id"]
    created = 0
    updated = 0
    now = datetime.now(timezone.utc)
    persisted = []
    for item in monitoring.get("alerts", []):
        if item.get("code") == "NO_RISK_INCREASE_DETECTED":
            continue
        fingerprint = f'{item["code"]}:{previous_id}:{latest_id}'
        alert = db.scalar(select(SecurityAlert).where(
            SecurityAlert.workspace_id == context["workspace_id"],
            SecurityAlert.fingerprint == fingerprint,
        ))
        if alert is None:
            alert = SecurityAlert(
                id=str(uuid.uuid4()), workspace_id=context["workspace_id"],
                fingerprint=fingerprint, code=item["code"],
                severity=item["severity"], message=item["message"],
                status="open", occurrences=1, first_seen_at=now, last_seen_at=now,
            )
            db.add(alert)
            _queue_alert_notifications(db, alert, context["workspace_id"])
            created += 1
        else:
            alert.last_seen_at = now
            updated += 1
        persisted.append(alert)
    db.commit()
    return {
        "created": created, "updated": updated,
        "alerts": [{
            "id": item.id, "code": item.code, "severity": item.severity,
            "message": item.message, "status": item.status,
            "occurrences": item.occurrences,
        } for item in persisted],
        "limitations": "Alerts are persisted from snapshot comparisons when this endpoint is invoked. Repeated evaluations of the same snapshot pair are deduplicated. This endpoint does not send email, chat, SMS, or push notifications.",
    }


def _queue_alert_notifications(db: Session, alert: SecurityAlert, workspace_id: str) -> int:
    preference = db.scalar(select(NotificationPreference).where(NotificationPreference.workspace_id == workspace_id))
    if preference is None:
        return 0
    rank = {"info": 0, "low": 1, "medium": 2, "warning": 2, "high": 3, "critical": 4}
    if rank.get(alert.severity, 0) < rank.get(preference.minimum_severity, 3):
        return 0
    now = datetime.now(timezone.utc)
    queued = 0
    channels = []
    if preference.email_enabled and preference.email_recipient:
        channels.append("email")
    if preference.slack_enabled:
        channels.append("slack")
    for channel in channels:
        existing = db.scalar(select(NotificationDelivery).where(
            NotificationDelivery.alert_id == alert.id,
            NotificationDelivery.channel == channel,
        ))
        if existing is None:
            db.add(NotificationDelivery(
                id=str(uuid.uuid4()), workspace_id=workspace_id,
                alert_id=alert.id, channel=channel, status="queued",
                attempts=0, created_at=now, updated_at=now,
            ))
            queued += 1
    return queued


@app.get("/api/v2/notifications/preferences")
def get_notification_preferences_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    item = db.scalar(select(NotificationPreference).where(NotificationPreference.workspace_id == context["workspace_id"]))
    if item is None:
        return {"minimum_severity": "high", "email_enabled": False, "email_recipient": None, "slack_enabled": False,
                "provider_configuration": {"email": bool(os.getenv("SMTP_HOST")), "slack": bool(os.getenv("SLACK_WEBHOOK_URL"))}}
    return {"minimum_severity": item.minimum_severity, "email_enabled": item.email_enabled,
            "email_recipient": item.email_recipient, "slack_enabled": item.slack_enabled,
            "provider_configuration": {"email": bool(os.getenv("SMTP_HOST")), "slack": bool(os.getenv("SLACK_WEBHOOK_URL"))}}


@app.put("/api/v2/notifications/preferences")
def put_notification_preferences_v2(
    payload: dict[str, Any],
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    require_role(context, "owner", "admin")
    severity = payload.get("minimum_severity", "high")
    if severity not in {"low", "medium", "high", "critical"}:
        raise HTTPException(status_code=422, detail="minimum_severity must be low, medium, high, or critical")
    email_enabled = payload.get("email_enabled", False)
    slack_enabled = payload.get("slack_enabled", False)
    recipient = payload.get("email_recipient")
    if not isinstance(email_enabled, bool) or not isinstance(slack_enabled, bool):
        raise HTTPException(status_code=422, detail="Notification channel flags must be booleans")
    if email_enabled and (not isinstance(recipient, str) or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", recipient.strip())):
        raise HTTPException(status_code=422, detail="A valid email_recipient is required when email is enabled")
    if slack_enabled and not os.getenv("SLACK_WEBHOOK_URL"):
        raise HTTPException(status_code=409, detail="Slack provider is not configured by the deployment administrator")
    if email_enabled and not os.getenv("SMTP_HOST"):
        raise HTTPException(status_code=409, detail="SMTP provider is not configured by the deployment administrator")
    workspace_id = context["workspace_id"]
    item = db.scalar(select(NotificationPreference).where(NotificationPreference.workspace_id == workspace_id))
    now = datetime.now(timezone.utc)
    if item is None:
        item = NotificationPreference(id=str(uuid.uuid4()), workspace_id=workspace_id, updated_at=now)
        db.add(item)
    item.minimum_severity = severity
    item.email_enabled = email_enabled
    item.email_recipient = recipient.strip() if email_enabled else None
    item.slack_enabled = slack_enabled
    item.updated_by_user_id = context["user"].id
    item.updated_at = now
    record_audit(db, context, "notifications.preferences.updated", "notification_preferences", item.id, {
        "minimum_severity": severity, "email_enabled": email_enabled, "slack_enabled": slack_enabled,
    })
    db.commit()
    return {"minimum_severity": item.minimum_severity, "email_enabled": item.email_enabled,
            "email_recipient": item.email_recipient, "slack_enabled": item.slack_enabled,
            "provider_configuration": {"email": bool(os.getenv("SMTP_HOST")), "slack": bool(os.getenv("SLACK_WEBHOOK_URL"))}}


@app.get("/api/v2/notifications/deliveries")
def list_notification_deliveries_v2(
    status: str | None = Query(default=None, pattern="^(queued|sent|failed)$"),
    limit: int = Query(default=100, ge=1, le=500),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    query = select(NotificationDelivery).where(NotificationDelivery.workspace_id == context["workspace_id"])
    if status:
        query = query.where(NotificationDelivery.status == status)
    rows = db.scalars(query.order_by(NotificationDelivery.created_at.desc()).limit(limit)).all()
    return {"deliveries_total": len(rows), "deliveries": [{
        "id": item.id, "alert_id": item.alert_id, "channel": item.channel,
        "status": item.status, "attempts": item.attempts, "max_attempts": item.max_attempts,
        "next_attempt_at": item.next_attempt_at.isoformat() if item.next_attempt_at else None,
        "last_error": item.last_error, "created_at": item.created_at.isoformat(),
        "updated_at": item.updated_at.isoformat(),
        "sent_at": item.sent_at.isoformat() if item.sent_at else None,
    } for item in rows]}


@app.get("/api/v2/notifications/summary")
def notification_summary_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Return workspace-scoped delivery counters for the notification operations centre."""
    workspace_id = context["workspace_id"]
    grouped = db.execute(
        select(NotificationDelivery.status, func.count(NotificationDelivery.id))
        .where(NotificationDelivery.workspace_id == workspace_id)
        .group_by(NotificationDelivery.status)
    ).all()
    counts = {status: count for status, count in grouped}
    channel_rows = db.execute(
        select(NotificationDelivery.channel, func.count(NotificationDelivery.id))
        .where(NotificationDelivery.workspace_id == workspace_id)
        .group_by(NotificationDelivery.channel)
    ).all()
    now = datetime.now(timezone.utc)
    due_query = select(func.count(NotificationDelivery.id)).where(
        NotificationDelivery.workspace_id == workspace_id,
        NotificationDelivery.status == "queued",
        or_(NotificationDelivery.next_attempt_at.is_(None), NotificationDelivery.next_attempt_at <= now),
    )
    waiting_query = select(func.count(NotificationDelivery.id)).where(
        NotificationDelivery.workspace_id == workspace_id,
        NotificationDelivery.status == "queued",
        NotificationDelivery.next_attempt_at > now,
    )
    return {
        "total": sum(counts.values()),
        "queued": counts.get("queued", 0),
        "sent": counts.get("sent", 0),
        "failed": counts.get("failed", 0),
        "dead_letter": counts.get("failed", 0),
        "retry_due": db.scalar(due_query) or 0,
        "retry_waiting": db.scalar(waiting_query) or 0,
        "by_channel": {channel: count for channel, count in channel_rows},
        "limitations": "Provider reachability is inferred from delivery outcomes; this endpoint does not actively probe SMTP or Slack."
    }


@app.post("/api/v2/notifications/deliveries/{delivery_id}/retry")
def retry_notification_delivery_v2(
    delivery_id: str,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    require_role(context, "owner", "admin")
    item = db.scalar(select(NotificationDelivery).where(
        NotificationDelivery.id == delivery_id,
        NotificationDelivery.workspace_id == context["workspace_id"],
    ))
    if item is None:
        raise HTTPException(status_code=404, detail="Delivery not found")
    if item.status != "failed":
        raise HTTPException(status_code=409, detail="Only failed deliveries can be retried")
    item.status = "queued"
    item.attempts = 0
    item.next_attempt_at = None
    item.last_error = None
    item.updated_at = datetime.now(timezone.utc)
    record_audit(db, context, "notification.delivery.retried", "notification_delivery", item.id, {"channel": item.channel})
    db.commit()
    return {"id": item.id, "status": item.status}


@app.get("/api/v2/alerts")
def list_security_alerts_v2(
    status: str | None = Query(default=None, pattern="^(open|acknowledged|resolved)$"),
    limit: int = Query(default=100, ge=1, le=500),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    query = select(SecurityAlert).where(SecurityAlert.workspace_id == context["workspace_id"])
    if status:
        query = query.where(SecurityAlert.status == status)
    rows = db.scalars(query.order_by(SecurityAlert.last_seen_at.desc()).limit(limit)).all()
    return {"alerts_total": len(rows), "alerts": [{
        "id": item.id, "code": item.code, "severity": item.severity,
        "message": item.message, "status": item.status,
        "occurrences": item.occurrences,
        "first_seen_at": item.first_seen_at.isoformat(),
        "last_seen_at": item.last_seen_at.isoformat(),
        "acknowledged_at": item.acknowledged_at.isoformat() if item.acknowledged_at else None,
        "resolved_at": item.resolved_at.isoformat() if item.resolved_at else None,
    } for item in rows]}


@app.patch("/api/v2/alerts/{alert_id}")
def update_security_alert_v2(
    alert_id: str,
    payload: dict[str, Any],
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    status = payload.get("status")
    if status not in {"acknowledged", "resolved"}:
        raise HTTPException(status_code=422, detail="status must be acknowledged or resolved")
    if status == "resolved":
        require_role(context, "owner", "admin")
    alert = db.scalar(select(SecurityAlert).where(
        SecurityAlert.id == alert_id,
        SecurityAlert.workspace_id == context["workspace_id"],
    ))
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    if status == "acknowledged":
        if alert.status == "resolved":
            raise HTTPException(status_code=409, detail="Resolved alerts cannot be acknowledged")
        alert.status = "acknowledged"
        alert.acknowledged_by_user_id = context["user"].id
        alert.acknowledged_at = datetime.now(timezone.utc)
    else:
        alert.status = "resolved"
        alert.resolved_at = datetime.now(timezone.utc)
    record_audit(db, context, f"alert.{status}", "security_alert", alert.id, {"code": alert.code})
    db.commit()
    return {"id": alert.id, "status": alert.status, "code": alert.code}


@app.get("/api/v2/analytics/intelligence")
def analytics_intelligence_v2(
    days: int = Query(default=90, ge=14, le=365),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Explainable risk movement and recurrence indicators; not an ML prediction."""
    workspace_id = context["workspace_id"]
    today = datetime.now(timezone.utc).date()
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    snapshots = db.scalars(select(SecurityPostureSnapshot).where(
        SecurityPostureSnapshot.workspace_id == workspace_id,
        SecurityPostureSnapshot.captured_at >= cutoff,
    ).order_by(SecurityPostureSnapshot.captured_at.asc()).limit(100)).all()
    trajectory = [{
        "captured_at": item.captured_at.isoformat() if item.captured_at else None,
        "risk_points": float((item.metrics or {}).get("risk_points", 0)),
        "active_findings": int((item.metrics or {}).get("active_findings_total", 0)),
        "overdue_remediation": int((item.metrics or {}).get("overdue_active_remediation", 0)),
    } for item in snapshots]
    projected = None
    daily_slope = None
    if len(trajectory) >= 2:
        first = snapshots[0].captured_at
        last = snapshots[-1].captured_at
        if first.tzinfo is None:
            first = first.replace(tzinfo=timezone.utc)
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        elapsed = max((last - first).total_seconds() / 86400, 1 / 24)
        daily_slope = round((trajectory[-1]["risk_points"] - trajectory[0]["risk_points"]) / elapsed, 3)
        projected = round(max(0, trajectory[-1]["risk_points"] + daily_slope * 30), 2)
    findings = db.execute(
        select(Finding.target_id, Target.name, Target.environment, Finding.severity, Finding.confidence, Finding.status)
        .join(Target, Target.id == Finding.target_id)
        .where(Finding.workspace_id == workspace_id)
    ).all()
    severity_points = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 0}
    confidence_factor = {"high": 1.0, "medium": 0.75, "low": 0.5}
    targets = {}
    for target_id, name, environment, severity, confidence, status in findings:
        item = targets.setdefault(target_id, {
            "target_id": target_id, "target_name": name, "environment": environment,
            "active_findings": 0, "risk_points": 0.0,
            "severity": {key: 0 for key in ("critical", "high", "medium", "low", "info")},
        })
        if status in {"open", "confirmed"}:
            item["active_findings"] += 1
            key = severity if severity in item["severity"] else "info"
            item["severity"][key] += 1
            item["risk_points"] += severity_points.get(severity, 0) * confidence_factor.get(confidence, 0.5)
    target_risk = sorted([{
        **item, "risk_points": round(item["risk_points"], 2),
    } for item in targets.values()], key=lambda item: (-item["risk_points"], -item["active_findings"], item["target_name"]))
    recurrence_rows = db.execute(select(FindingEvent.finding_id).where(
        FindingEvent.workspace_id == workspace_id,
        FindingEvent.event_type == "status_changed",
        FindingEvent.previous_status == "resolved",
        FindingEvent.new_status.in_(("open", "confirmed")),
    )).all()
    recurrence_counts = {}
    for (finding_id,) in recurrence_rows:
        recurrence_counts[finding_id] = recurrence_counts.get(finding_id, 0) + 1
    recurring_ids = [key for key, count in recurrence_counts.items() if count]
    recurring_findings = db.scalars(select(Finding).where(
        Finding.workspace_id == workspace_id,
        Finding.id.in_(recurring_ids) if recurring_ids else Finding.id == "__none__",
    )).all()
    recurring = [{
        "finding_id": item.id, "title": item.title, "severity": item.severity,
        "reopen_events": recurrence_counts[item.id],
    } for item in recurring_findings]
    return {
        "window_days": days,
        "snapshot_count": len(trajectory),
        "risk_trajectory": trajectory,
        "risk_movement": {
            "daily_slope": daily_slope,
            "projected_30_day_risk_points": projected,
            "direction": "increasing" if daily_slope is not None and daily_slope > 0 else "decreasing" if daily_slope is not None and daily_slope < 0 else "flat_or_insufficient_data",
            "method": "Straight-line extrapolation of first-to-latest heuristic risk points; not machine learning.",
        },
        "target_risk": target_risk[:50],
        "recurrence": {"recurring_findings_total": len(recurring), "items": recurring[:50]},
        "limitations": "Projection is a simple descriptive extrapolation, not a probability, forecast guarantee, CVSS score, exploitability assessment, or compliance result. It requires at least two snapshots. Recurrence counts only recorded status transitions from resolved back to open/confirmed; it cannot identify similar but separately created findings.",
    }


@app.get("/api/v2/analytics/advanced-intelligence")
def analytics_advanced_intelligence_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Workspace-scoped environment, module, finding-age and remediation-age indicators."""
    workspace_id = context["workspace_id"]
    today = datetime.now(timezone.utc).date()
    rows = db.execute(
        select(
            Finding.id, Finding.severity, Finding.confidence, Finding.status,
            Finding.module, Finding.created_at, Target.id, Target.name,
            Target.environment, FindingRemediation.status,
            FindingRemediation.due_date, FindingRemediation.created_at,
        )
        .join(Target, Target.id == Finding.target_id)
        .outerjoin(FindingRemediation, FindingRemediation.finding_id == Finding.id)
        .where(Finding.workspace_id == workspace_id, Target.workspace_id == workspace_id)
        .order_by(Finding.created_at.asc(), Finding.id.asc())
    ).all()
    severity_points = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 0}
    confidence_factor = {"high": 1.0, "medium": 0.75, "low": 0.5}
    age_keys = ("0_7_days", "8_30_days", "31_90_days", "over_90_days")
    finding_age = {key: {"total": 0, "active": 0} for key in age_keys}
    remediation_age = {key: {"total": 0, "overdue": 0} for key in age_keys}
    environments = {}
    modules = {}
    critical_high_by_target = {}
    active_total = critical_total = high_total = 0
    now = datetime.now(timezone.utc)

    def age_bucket(days_old):
        if days_old <= 7:
            return "0_7_days"
        if days_old <= 30:
            return "8_30_days"
        if days_old <= 90:
            return "31_90_days"
        return "over_90_days"

    for row in rows:
        (finding_id, severity, confidence, status, module, created_at,
         target_id, target_name, environment, plan_status, due_date,
         plan_created_at) = row
        active = status in {"open", "confirmed"}
        finding_days = max(0, (today - (created_at.date() if created_at else today)).days)
        bucket = age_bucket(finding_days)
        finding_age[bucket]["total"] += 1
        if active:
            finding_age[bucket]["active"] += 1
            active_total += 1
            if severity == "critical":
                critical_total += 1
            if severity == "high":
                high_total += 1
        points = severity_points.get(severity, 0) * confidence_factor.get(confidence, 0.5) if active else 0.0
        env_key = environment or "unknown"
        env = environments.setdefault(env_key, {
            "environment": env_key, "targets": set(), "active_findings": 0,
            "critical": 0, "high": 0, "risk_points": 0.0,
        })
        env["targets"].add(target_id)
        if active:
            env["active_findings"] += 1
            env["risk_points"] += points
            if severity in {"critical", "high"}:
                env[severity] += 1
                concentration = critical_high_by_target.setdefault(target_id, {
                    "target_id": target_id, "target_name": target_name, "critical_high_findings": 0,
                })
                concentration["critical_high_findings"] += 1
        mod = modules.setdefault(module or "general", {
            "module": module or "general", "active_findings": 0, "risk_points": 0.0,
            "critical": 0, "high": 0,
        })
        if active:
            mod["active_findings"] += 1
            mod["risk_points"] += points
            if severity in {"critical", "high"}:
                mod[severity] += 1
        if plan_status in {"planned", "in_progress", "submitted"} and plan_created_at:
            plan_time = plan_created_at
            if plan_time.tzinfo is None:
                plan_time = plan_time.replace(tzinfo=timezone.utc)
            plan_days = max(0, (now.date() - plan_time.date()).days)
            plan_bucket = age_bucket(plan_days)
            remediation_age[plan_bucket]["total"] += 1
            if due_date and due_date < today:
                remediation_age[plan_bucket]["overdue"] += 1

    env_items = [{
        **item, "targets": len(item["targets"]), "risk_points": round(item["risk_points"], 2),
    } for item in environments.values()]
    env_items.sort(key=lambda x: (-x["risk_points"], x["environment"]))
    module_items = sorted(
        [{**item, "risk_points": round(item["risk_points"], 2)} for item in modules.values()],
        key=lambda x: (-x["risk_points"], x["module"]),
    )
    concentration = sorted(
        critical_high_by_target.values(),
        key=lambda x: (-x["critical_high_findings"], x["target_name"]),
    )
    total_critical_high = critical_total + high_total
    for item in concentration:
        item["share_percent"] = round(item["critical_high_findings"] * 100 / total_critical_high, 1) if total_critical_high else 0.0
    return {
        "active_findings_total": active_total,
        "critical_active": critical_total,
        "high_active": high_total,
        "environments": env_items,
        "modules": module_items,
        "finding_age": finding_age,
        "remediation_age": remediation_age,
        "critical_high_concentration": {
            "total_critical_high": total_critical_high,
            "targets": concentration[:20],
            "top_target_share_percent": concentration[0]["share_percent"] if concentration else 0.0,
        },
        "limitations": "Age is measured from record creation, not confirmed exposure start or remediation start. Remediation ageing includes only active plans and uses plan creation time; overdue means the due date is before today. Environment and module totals reflect current active findings. Concentration is a distribution of recorded critical/high findings, not exploitability or business impact. Risk points are heuristic triage, not CVSS.",
    }


@app.get("/api/v2/analytics/governance")
def analytics_governance_v2(
    limit: int = 100,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Prioritise current active findings using transparent severity and workflow signals."""
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 500")
    workspace_id = context["workspace_id"]
    today = datetime.now(timezone.utc).date()
    rows = db.execute(
        select(
            Finding.id, Finding.title, Finding.severity, Finding.confidence,
            Finding.status, Finding.module, Finding.created_at,
            Target.id, Target.name, Target.environment,
            FindingRemediation.id, FindingRemediation.status,
            FindingRemediation.assigned_to_user_id, FindingRemediation.due_date,
        )
        .join(Target, Target.id == Finding.target_id)
        .outerjoin(FindingRemediation, FindingRemediation.finding_id == Finding.id)
        .where(
            Finding.workspace_id == workspace_id,
            Finding.status.in_(("open", "confirmed")),
        )
        .order_by(Finding.created_at.asc(), Finding.id.asc())
    ).all()
    severity_points = {"critical": 100, "high": 70, "medium": 40, "low": 20, "info": 5}
    confidence_factor = {"high": 1.0, "medium": 0.75, "low": 0.5}
    items = []
    summary = {
        "critical_active": 0, "high_active": 0, "overdue_active": 0,
        "critical_overdue": 0, "high_overdue": 0, "unassigned_active": 0,
        "without_active_remediation": 0, "due_within_7_days": 0,
        "production_active": 0,
    }
    for row in rows:
        (
            finding_id, title, severity, confidence, finding_status, module,
            created_at, target_id, target_name, environment, remediation_id,
            remediation_status, assignee_id, due_date,
        ) = row
        if severity in {"critical", "high"}:
            summary[f"{severity}_active"] += 1
        active_plan = remediation_id is not None and remediation_status in {"planned", "in_progress", "submitted"}
        overdue = bool(active_plan and due_date and due_date < today)
        due_soon = bool(active_plan and due_date and today <= due_date <= today + timedelta(days=7))
        no_active_plan = not active_plan
        unassigned = bool(active_plan and assignee_id is None)
        production = (environment or "").lower() == "production"
        if overdue:
            summary["overdue_active"] += 1
            if severity in {"critical", "high"}:
                summary[f"{severity}_overdue"] += 1
        if unassigned:
            summary["unassigned_active"] += 1
        if no_active_plan:
            summary["without_active_remediation"] += 1
        if due_soon:
            summary["due_within_7_days"] += 1
        if production:
            summary["production_active"] += 1
        score = round(
            severity_points.get(severity, 5)
            * confidence_factor.get(confidence, 0.5)
            + (35 if overdue else 0)
            + (15 if no_active_plan else 0)
            + (8 if unassigned else 0)
            + (20 if production else 0)
            + (8 if due_soon else 0)
        , 2)
        if severity == "critical" and (overdue or production):
            tier = "urgent"
        elif severity == "critical" or (severity == "high" and overdue):
            tier = "high"
        elif severity == "high" or overdue:
            tier = "elevated"
        else:
            tier = "standard"
        items.append({
            "finding_id": finding_id, "title": title, "severity": severity,
            "confidence": confidence, "finding_status": finding_status,
            "module": module, "target_id": target_id, "target_name": target_name,
            "environment": environment, "remediation_status": remediation_status,
            "assigned_to_user_id": assignee_id,
            "due_date": due_date.isoformat() if due_date else None,
            "overdue": overdue, "due_within_7_days": due_soon,
            "without_active_remediation": no_active_plan, "unassigned": unassigned,
            "priority_score": score, "escalation_tier": tier,
        })
    items.sort(key=lambda item: (-item["priority_score"], item["target_name"].lower(), item["title"].lower()))
    return {
        "active_findings_total": len(items),
        "summary": summary,
        "priority_queue": items[:limit],
        "priority_model": {
            "severity_points": severity_points,
            "confidence_factor": confidence_factor,
            "additional_points": {
                "overdue": 35, "no_active_remediation": 15,
                "unassigned": 8, "production_environment": 20,
                "due_within_7_days": 8,
            },
            "escalation_tiers": {
                "urgent": "Critical finding with overdue remediation or production environment.",
                "high": "Critical finding, or high finding with overdue remediation.",
                "elevated": "High finding or any overdue active finding.",
                "standard": "Other active findings.",
            },
        },
        "limitations": "Priority scores are transparent workflow heuristics, not CVSS, exploitability, business impact, or compliance ratings. They do not prove vulnerability or remediation effectiveness. Only recorded open/confirmed findings are included. The endpoint does not send notifications or automatically change finding status.",
    }


@app.get("/api/v2/analytics/triage-quality")
def analytics_triage_quality_v2(
    limit: int = Query(default=100, ge=1, le=500),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Surface human-review candidates and historical disposition patterns; never auto-label findings."""
    workspace_id = context["workspace_id"]
    rows = db.execute(
        select(
            Finding.id, Finding.target_id, Target.name, Finding.rule_id,
            Finding.title, Finding.severity, Finding.confidence, Finding.module,
            Finding.filename, Finding.line, Finding.status, Finding.created_at,
        )
        .join(Target, Target.id == Finding.target_id)
        .where(Finding.workspace_id == workspace_id)
        .order_by(Finding.created_at.desc(), Finding.id.desc())
        .limit(5000)
    ).all()
    groups = {}
    review_candidates = []
    status_totals = {"open": 0, "confirmed": 0, "false_positive": 0, "resolved": 0}
    for row in rows:
        (finding_id, target_id, target_name, rule_id, title, severity,
         confidence, module, filename, line, status, created_at) = row
        status_totals[status] = status_totals.get(status, 0) + 1
        key = (rule_id, module)
        group = groups.setdefault(key, {
            "rule_id": rule_id, "module": module, "observations": 0,
            "false_positive": 0, "confirmed": 0, "open": 0, "resolved": 0,
        })
        group["observations"] += 1
        group[status] = group.get(status, 0) + 1
        if status in {"open", "confirmed"} and confidence == "low":
            review_candidates.append({
                "finding_id": finding_id, "target_id": target_id,
                "target_name": target_name, "rule_id": rule_id,
                "title": title, "severity": severity, "confidence": confidence,
                "module": module, "filename": filename, "line": line,
                "status": status, "created_at": created_at.isoformat() if created_at else None,
                "review_reason": "Low-confidence active finding: validate source context and evidence before escalation.",
            })
    patterns = []
    for group in groups.values():
        total = group["observations"]
        group["false_positive_rate_percent"] = round(group["false_positive"] * 100 / total, 1) if total else 0.0
        group["historical_false_positive_signal"] = (
            "elevated" if total >= 5 and group["false_positive_rate_percent"] >= 40
            else "limited_history" if total < 5
            else "no_elevated_signal"
        )
        patterns.append(group)
    patterns.sort(key=lambda item: (-item["false_positive_rate_percent"], -item["observations"], item["rule_id"]))
    review_candidates.sort(key=lambda item: (
        item["severity"] not in {"critical", "high"},
        item["created_at"] or "",
    ))
    return {
        "records_considered": len(rows),
        "status_totals": status_totals,
        "low_confidence_active_total": len(review_candidates),
        "review_candidates": review_candidates[:limit],
        "rule_module_disposition": patterns[:limit],
        "methodology": "Historical disposition rates are descriptive signals grouped by rule ID and module. They are not model accuracy, calibrated probabilities, or proof that a current finding is false positive.",
        "limitations": "Only the latest 5,000 stored findings are considered. Low confidence is a human-review prompt, not an automatic downgrade. No finding status is changed by this endpoint.",
    }


@app.get("/api/v2/analytics/correlation")
def analytics_correlation_v2(
    limit: int = Query(default=100, ge=1, le=500),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Correlate active findings by shared CWE/category across authorised workspace targets."""
    rows = db.execute(
        select(
            Finding.id, Finding.target_id, Target.name, Target.environment,
            Finding.rule_id, Finding.title, Finding.severity, Finding.confidence,
            Finding.category, Finding.cwe, Finding.module, Finding.filename,
            Finding.line, Finding.status, Finding.remediation,
        )
        .join(Target, Target.id == Finding.target_id)
        .where(
            Finding.workspace_id == context["workspace_id"],
            Finding.status.in_(("open", "confirmed")),
        )
        .order_by(Finding.created_at.desc(), Finding.id.desc())
        .limit(5000)
    ).all()
    clusters = {}
    for row in rows:
        (finding_id, target_id, target_name, environment, rule_id, title,
         severity, confidence, category, cwe, module, filename, line,
         status, remediation) = row
        key = ((cwe or "unknown").strip().lower(), (category or "unknown").strip().lower())
        cluster = clusters.setdefault(key, {
            "cwe": cwe, "category": category, "findings": [],
            "_targets": {}, "_modules": set(), "_rules": set(),
            "_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        })
        cluster["findings"].append({
            "finding_id": finding_id, "target_id": target_id,
            "target_name": target_name, "environment": environment,
            "rule_id": rule_id, "title": title, "severity": severity,
            "confidence": confidence, "module": module, "filename": filename,
            "line": line, "status": status, "remediation": remediation,
        })
        target = cluster["_targets"].setdefault(target_id, {
            "target_id": target_id, "target_name": target_name,
            "environment": environment, "findings": 0,
        })
        target["findings"] += 1
        cluster["_modules"].add(module)
        cluster["_rules"].add(rule_id)
        cluster["_severity"][severity] = cluster["_severity"].get(severity, 0) + 1

    results = []
    for cluster in clusters.values():
        targets = list(cluster.pop("_targets").values())
        modules = sorted(cluster.pop("_modules"))
        rules = sorted(cluster.pop("_rules"))
        severity_counts = cluster.pop("_severity")
        target_count = len(targets)
        rule_count = len(rules)
        finding_count = len(cluster["findings"])
        if target_count >= 2 and rule_count == 1:
            signal = "strong_rule_match"
        elif target_count >= 2:
            signal = "shared_weakness_pattern"
        elif finding_count >= 2:
            signal = "same_target_cluster"
        else:
            signal = "single_finding"
        cluster.update({
            "finding_count": finding_count,
            "target_count": target_count,
            "targets": sorted(targets, key=lambda item: item["target_name"].lower()),
            "modules": modules,
            "rule_ids": rules,
            "severity_counts": severity_counts,
            "correlation_signal": signal,
            "priority": "critical" if severity_counts["critical"] else "high" if severity_counts["high"] else "medium" if severity_counts["medium"] else "low",
        })
        results.append(cluster)
    results.sort(key=lambda item: (
        item["target_count"] < 2,
        -item["target_count"],
        -item["finding_count"],
        item["cwe"],
        item["category"],
    ))
    return {
        "active_findings_considered": len(rows),
        "correlation_clusters": len(results),
        "cross_target_clusters": sum(1 for item in results if item["target_count"] >= 2),
        "clusters": results[:limit],
        "methodology": "Findings are grouped by exact CWE and category labels. Cross-target grouping is a review lead, not proof of shared root cause or exploitability.",
        "limitations": "Only active open/confirmed findings in the latest 5,000 records are considered. Taxonomy quality affects grouping; renamed rules, differing CWE labels, or unrelated implementations can split or combine clusters. No active scan, code execution, or automatic remediation occurs.",
    }


@app.get("/api/v2/analytics/remediation-recommendations")
def remediation_recommendations_v2(
    limit: int = Query(default=100, ge=1, le=500),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Return deterministic SQL injection fix guidance for active workspace findings."""
    rows = db.execute(
        select(
            Finding.id, Finding.rule_id, Finding.title, Finding.severity,
            Finding.confidence, Finding.cwe, Finding.category, Finding.module,
            Finding.filename, Finding.line, Finding.remediation,
            Target.name, Target.environment,
            FindingRemediation.status, FindingRemediation.due_date,
            FindingRemediation.assigned_to_user_id,
        )
        .join(Target, Target.id == Finding.target_id)
        .outerjoin(
            FindingRemediation,
            (FindingRemediation.finding_id == Finding.id)
            & (FindingRemediation.workspace_id == context["workspace_id"]),
        )
        .where(
            Finding.workspace_id == context["workspace_id"],
            Finding.status.in_(("open", "confirmed")),
        )
        .order_by(Finding.created_at.desc(), Finding.id.desc())
        .limit(5000)
    ).all()
    today = datetime.now(timezone.utc).date()
    severity_points = {"critical": 100, "high": 75, "medium": 50, "low": 25, "info": 10}
    confidence_factor = {"high": 1.0, "medium": 0.8, "low": 0.6}
    recommendations = []
    for row in rows:
        (finding_id, rule_id, title, severity, confidence, cwe, category,
         module, filename, line, existing_remediation, target_name, environment,
         plan_status, due_date, assignee_id) = row
        is_sqli = (cwe or "").upper() == "CWE-89" or "sql" in (category or "").lower()
        if not is_sqli:
            continue
        active_plan = plan_status in {"planned", "in_progress", "submitted"}
        overdue = bool(active_plan and due_date and due_date < today)
        no_plan = not active_plan
        production = (environment or "").lower() == "production"
        score = round(
            severity_points.get(severity, 25) * confidence_factor.get(confidence, 0.6)
            + (30 if overdue else 0) + (15 if no_plan else 0)
            + (20 if production else 0) + (5 if not assignee_id else 0), 1
        )
        recommendations.append({
            "finding_id": finding_id, "rule_id": rule_id, "title": title,
            "severity": severity, "confidence": confidence, "cwe": cwe,
            "category": category, "module": module, "filename": filename,
            "line": line, "target_name": target_name, "environment": environment,
            "existing_remediation": existing_remediation,
            "remediation_status": plan_status or "not_planned",
            "due_date": due_date.isoformat() if due_date else None,
            "assigned": bool(assignee_id), "overdue": overdue,
            "priority_score": score,
            "root_cause": "Untrusted data may be incorporated into SQL statement text instead of being bound as a value.",
            "recommended_fix": [
                "Replace string interpolation, concatenation, or formatting with the database driver's parameterised query API.",
                "Bind every untrusted value as a parameter; do not attempt to secure SQL by escaping quotes or applying a blacklist.",
                "For dynamic identifiers (table/column names), use a strict allowlist because bind parameters generally represent values, not SQL identifiers.",
                "Apply least-privilege database credentials and avoid exposing raw database errors to end users.",
            ],
            "secure_examples": {
                "python_dbapi": 'cursor.execute("SELECT * FROM records WHERE id = %s", (record_id,))  # placeholder is driver-specific; SQLite uses ?',
                "php_pdo": "$stmt = $pdo->prepare('SELECT * FROM records WHERE id = :id');\n$stmt->execute(['id' => $recordId]);",
                "java_jdbc": 'PreparedStatement ps = connection.prepareStatement("SELECT * FROM records WHERE id = ?");\nps.setLong(1, recordId);',
                "node_postgresql": "await pool.query('SELECT * FROM records WHERE id = $1', [recordId]);",
                "node_mysql2": "await connection.execute('SELECT * FROM records WHERE id = ?', [recordId]);",
            },
            "verification_checklist": [
                "Confirm quotes, comments, Unicode, null, and delimiter-containing input are treated as data.",
                "Add regression tests for valid, invalid, boundary, and unexpected input.",
                "Confirm authorization and tenant filters remain in the parameterised query.",
                "Verify error responses do not disclose SQL, schema, credentials, or stack traces.",
                "Review database account permissions and confirm least privilege.",
            ],
            "guidance_basis": "Deterministic CWE-89 guidance; examples are driver-specific and must be adapted to the application's actual database driver.",
        })
    recommendations.sort(key=lambda item: (-item["priority_score"], item["target_name"].lower(), item["finding_id"]))
    return {
        "active_sqli_findings_considered": len(recommendations),
        "recommendations": recommendations[:limit],
        "priority_model": {
            "severity_points": severity_points,
            "confidence_factor": confidence_factor,
            "additional_points": {"overdue_plan": 30, "no_active_plan": 15, "production_target": 20, "unassigned_plan": 5},
            "meaning": "Workflow prioritisation heuristic only; not CVSS, exploitability, or measured business impact.",
        },
        "limitations": "Guidance is deterministic and limited to active findings classified as CWE-89 or SQL-related category. Code examples are illustrative, driver-specific, and not automatically applied. Review the actual query, ORM, driver, and application context before changing code. This endpoint does not modify findings or remediation plans.",
    }


@app.get("/api/v2/analytics/team-workload")
def analytics_team_workload_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Workspace-scoped workload view based on assigned remediation plans."""
    workspace_id = context["workspace_id"]
    members = db.execute(
        select(AppUser.id, AppUser.display_name, AppUser.email, WorkspaceMember.role)
        .join(WorkspaceMember, WorkspaceMember.user_id == AppUser.id)
        .where(WorkspaceMember.workspace_id == workspace_id, AppUser.is_active.is_(True))
        .order_by(AppUser.display_name.asc())
    ).all()
    plans = db.execute(
        select(
            FindingRemediation.assigned_to_user_id, FindingRemediation.status,
            FindingRemediation.due_date, FindingRemediation.created_at,
            FindingRemediation.updated_at, Finding.severity, Finding.status,
            Target.name,
        )
        .join(Finding, Finding.id == FindingRemediation.finding_id)
        .join(Target, Target.id == Finding.target_id)
        .where(FindingRemediation.workspace_id == workspace_id)
    ).all()
    today = datetime.now(timezone.utc).date()
    due_soon_end = today + timedelta(days=7)
    people = {}
    for member_id, display_name, email, role in members:
        people[member_id] = {
            "user_id": member_id, "display_name": display_name, "email": email,
            "role": role, "assigned_total": 0, "active": 0, "overdue": 0,
            "due_within_7_days": 0, "unassigned": False,
            "by_status": {"planned": 0, "in_progress": 0, "submitted": 0, "verified": 0, "rejected": 0},
            "active_by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "decided_plans": 0, "mean_days_to_last_update": None,
            "_durations": [],
        }
    unassigned = {
        "user_id": None, "display_name": "Unassigned", "email": None, "role": None,
        "assigned_total": 0, "active": 0, "overdue": 0, "due_within_7_days": 0,
        "unassigned": True,
        "by_status": {"planned": 0, "in_progress": 0, "submitted": 0, "verified": 0, "rejected": 0},
        "active_by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "decided_plans": 0, "mean_days_to_last_update": None, "_durations": [],
    }
    for assignee_id, status, due_date, created_at, updated_at, severity, finding_status, target_name in plans:
        person = unassigned if assignee_id is None or assignee_id not in people else people[assignee_id]
        person["assigned_total"] += 1
        person["by_status"][status] = person["by_status"].get(status, 0) + 1
        active = status in {"planned", "in_progress", "submitted"}
        if active:
            person["active"] += 1
            if due_date and due_date < today:
                person["overdue"] += 1
            if due_date and today <= due_date <= due_soon_end:
                person["due_within_7_days"] += 1
            if finding_status in {"open", "confirmed"}:
                key = severity if severity in person["active_by_severity"] else "info"
                person["active_by_severity"][key] += 1
        if status in {"verified", "rejected"} and created_at and updated_at:
            person["_durations"].append(max(0.0, (updated_at - created_at).total_seconds() / 86400))
    result = []
    for person in list(people.values()) + ([unassigned] if unassigned["assigned_total"] else []):
        durations = person.pop("_durations")
        person["decided_plans"] = len(durations)
        person["mean_days_to_last_update"] = round(sum(durations) / len(durations), 2) if durations else None
        result.append(person)
    result.sort(key=lambda p: (p["unassigned"], -p["overdue"], -p["active"], p["display_name"].lower()))
    return {
        "workspace_id": workspace_id,
        "members_total": len(members),
        "plans_total": len(plans),
        "assigned_total": sum(1 for row in plans if row[0] is not None and row[0] in people),
        "unassigned_total": unassigned["assigned_total"],
        "active_total": sum(1 for row in plans if row[1] in {"planned", "in_progress", "submitted"}),
        "overdue_total": sum(1 for row in plans if row[1] in {"planned", "in_progress", "submitted"} and row[2] and row[2] < today),
        "due_within_7_days_total": sum(1 for row in plans if row[1] in {"planned", "in_progress", "submitted"} and row[2] and today <= row[2] <= due_soon_end),
        "people": result,
        "limitations": "Workload counts reflect current remediation-plan assignments and statuses, not developer productivity, code quality, effort, or individual performance. Historical ownership changes are not reconstructed. Mean days measures plan creation to last update for decided plans, not verified fix time. Dates use UTC.",
    }


@app.get("/api/v2/analytics/remediation-effectiveness")
def analytics_remediation_effectiveness_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Report observed remediation dispositions alongside the linked finding's current status."""
    workspace_id = context["workspace_id"]
    rows = db.execute(
        select(
            FindingRemediation.id, FindingRemediation.status,
            FindingRemediation.assigned_to_user_id, FindingRemediation.created_at,
            FindingRemediation.updated_at, FindingRemediation.due_date,
            Finding.id, Finding.title, Finding.severity, Finding.status,
            Finding.module, Target.id, Target.name,
        )
        .join(Finding, Finding.id == FindingRemediation.finding_id)
        .join(Target, Target.id == Finding.target_id)
        .where(FindingRemediation.workspace_id == workspace_id)
        .order_by(FindingRemediation.updated_at.desc())
    ).all()
    by_plan_status = {key: 0 for key in ("planned", "in_progress", "submitted", "verified", "rejected")}
    by_module = {}
    by_target = {}
    verified_total = 0
    verified_and_resolved = 0
    verified_but_active = 0
    rejected_total = 0
    active_unverified = 0
    items = []
    for row in rows:
        (
            plan_id, plan_status, assignee, created_at, updated_at, due_date,
            finding_id, title, severity, finding_status, module, target_id, target_name,
        ) = row
        by_plan_status[plan_status] += 1
        if plan_status == "verified":
            verified_total += 1
            if finding_status == "resolved":
                verified_and_resolved += 1
            elif finding_status in {"open", "confirmed"}:
                verified_but_active += 1
        elif plan_status == "rejected":
            rejected_total += 1
        elif finding_status in {"open", "confirmed"}:
            active_unverified += 1
        module_item = by_module.setdefault(module, {"plans": 0, "verified": 0, "rejected": 0, "linked_findings_resolved": 0})
        module_item["plans"] += 1
        if plan_status == "verified":
            module_item["verified"] += 1
            if finding_status == "resolved":
                module_item["linked_findings_resolved"] += 1
        if plan_status == "rejected":
            module_item["rejected"] += 1
        target_item = by_target.setdefault(target_id, {"target_id": target_id, "target_name": target_name, "plans": 0, "verified": 0, "rejected": 0, "linked_findings_resolved": 0})
        target_item["plans"] += 1
        if plan_status == "verified":
            target_item["verified"] += 1
            if finding_status == "resolved":
                target_item["linked_findings_resolved"] += 1
        if plan_status == "rejected":
            target_item["rejected"] += 1
        items.append({
            "remediation_id": plan_id, "finding_id": finding_id,
            "finding_title": title, "severity": severity, "module": module,
            "target_id": target_id, "target_name": target_name,
            "remediation_status": plan_status, "finding_status": finding_status,
            "assigned_to_user_id": assignee,
            "created_at": created_at.isoformat() if created_at else None,
            "updated_at": updated_at.isoformat() if updated_at else None,
            "due_date": due_date.isoformat() if due_date else None,
        })
    return {
        "plans_total": len(rows),
        "by_status": by_plan_status,
        "verified_total": verified_total,
        "verified_with_resolved_finding": verified_and_resolved,
        "verified_with_active_finding": verified_but_active,
        "rejected_total": rejected_total,
        "active_findings_without_verified_remediation": active_unverified,
        "verified_and_resolved_share_percent": round(verified_and_resolved / verified_total * 100, 2) if verified_total else None,
        "by_module": by_module,
        "by_target": list(by_target.values()),
        "items": items[:100],
        "limitations": "This is a workflow correlation, not proof of remediation effectiveness. It compares the current remediation-plan disposition with the linked finding's current status; it does not establish causality, code-level fix validation, or whether a finding was resolved before or after verification. Verified is a human review disposition. Results include at most 100 detail rows, while aggregate counts cover all workspace plans.",
    }


@app.get("/api/v2/analytics/executive-report")
def analytics_executive_report_v2(
    format: str = Query(default="pdf", pattern="^(pdf|json|csv)$"),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Generate a workspace-level executive summary from recorded analytics."""
    overview = analytics_overview_v2(context=context, db=db)
    remediation = analytics_remediation_effectiveness_v2(context=context, db=db)
    lifecycle = analytics_lifecycle_v2(context=context, db=db)
    posture = analytics_posture_v2(context=context, db=db)
    governance = analytics_governance_v2(context=context, db=db)
    advanced = analytics_advanced_intelligence_v2(context=context, db=db)
    report = {
        "report_title": "SQLGuard AI Executive Security Summary",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "workspace_id": context["workspace_id"],
        "overview": overview,
        "remediation_effectiveness": remediation,
        "lifecycle": lifecycle,
        "target_posture": posture,
        "security_governance": governance,
        "advanced_intelligence": advanced,
        "scope_note": "This report summarises stored passive/source-review records and human workflow dispositions. It is not an active penetration test, exploit validation, compliance attestation, or proof that targets are secure.",
    }
    if format == "json":
        return report
    if format == "csv":
        import csv
        from io import StringIO
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(["section", "name", "environment_or_module", "count", "risk_points", "share_percent", "age_bucket", "overdue"])
        for item in advanced.get("environments", []):
            writer.writerow(["environment", item["environment"], "", item["active_findings"], item["risk_points"], "", "", ""])
        for item in advanced.get("modules", []):
            writer.writerow(["module", item["module"], "", item["active_findings"], item["risk_points"], "", "", ""])
        for bucket, item in advanced.get("finding_age", {}).items():
            writer.writerow(["finding_age", "", "", item["total"], "", "", bucket, ""])
        for bucket, item in advanced.get("remediation_age", {}).items():
            writer.writerow(["remediation_age", "", "", item["total"], "", "", bucket, item["overdue"]])
        for item in advanced.get("critical_high_concentration", {}).get("targets", []):
            writer.writerow(["critical_high_target", item["target_name"], "", item["critical_high_findings"], "", item["share_percent"], "", ""])
        from fastapi.responses import Response
        return Response(content=output.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=sqlguard-security-intelligence.csv"})
    from xml.sax.saxutils import escape
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=16*mm, leftMargin=16*mm, topMargin=16*mm, bottomMargin=16*mm, title="SQLGuard AI Executive Security Summary")
    styles = getSampleStyleSheet()
    story = [Paragraph("SQLGuard AI — Executive Security Summary", styles["Title"]), Paragraph("Generated: " + escape(report["generated_at"]), styles["Normal"]), Spacer(1, 8)]
    findings = overview.get("findings", {})
    rows = [
        ["Metric", "Recorded value"],
        ["Targets", str(overview.get("workspace", {}).get("targets", 0))],
        ["Assessments", str(overview.get("workspace", {}).get("assessments_total", 0))],
        ["Findings", str(findings.get("total", 0))],
        ["Active findings", str(findings.get("active_total", 0))],
        ["Verified remediation plans", str(remediation.get("verified_total", 0))],
        ["Verified plans linked to resolved findings", str(remediation.get("verified_with_resolved_finding", 0))],
        ["Verified plans linked to active findings", str(remediation.get("verified_with_active_finding", 0))],
        ["Findings reopened after resolution", str(lifecycle.get("reopened_after_resolution", 0))],
        ["Targets with active findings", str(posture.get("targets_with_active_findings", 0))],
        ["Critical active findings", str(governance.get("summary", {}).get("critical_active", 0))],
        ["Overdue active remediation", str(governance.get("summary", {}).get("overdue_active", 0))],
    ]
    table = Table(rows, colWidths=[105*mm, 60*mm], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#243247")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), 0.35, colors.HexColor("#cbd5e1")),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("PADDING", (0,0), (-1,-1), 6),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
    ]))
    story.extend([Paragraph("Executive metrics", styles["Heading2"]), table, Spacer(1, 10)])
    story.append(Paragraph("Severity distribution", styles["Heading2"]))
    story.append(Paragraph(escape(str(findings.get("by_severity", {}))), styles["BodyText"]))
    story.append(Paragraph("Security governance priority queue", styles["Heading2"]))
    story.append(Paragraph("Active findings prioritised: " + str(governance.get("active_findings_total", 0)), styles["BodyText"]))
    story.append(Paragraph(escape(governance["limitations"]), styles["BodyText"]))
    story.append(Paragraph("Remediation workflow status", styles["Heading2"]))
    story.append(Paragraph(escape(str(remediation.get("by_status", {}))), styles["BodyText"]))
    story.append(Paragraph("Advanced security intelligence", styles["Heading2"]))
    story.append(Paragraph("Environment comparison: " + escape(str([{ "environment": x["environment"], "active_findings": x["active_findings"], "risk_points": x["risk_points"] } for x in advanced.get("environments", [])])), styles["BodyText"]))
    story.append(Paragraph("Module concentration: " + escape(str([{ "module": x["module"], "active_findings": x["active_findings"], "risk_points": x["risk_points"] } for x in advanced.get("modules", [])])), styles["BodyText"]))
    story.append(Paragraph("Finding age buckets: " + escape(str(advanced.get("finding_age", {}))), styles["BodyText"]))
    story.append(Paragraph("Active remediation age buckets: " + escape(str(advanced.get("remediation_age", {}))), styles["BodyText"]))
    story.append(Paragraph("Critical/high concentration by target: " + escape(str(advanced.get("critical_high_concentration", {}))), styles["BodyText"]))
    story.append(Paragraph(escape(advanced["limitations"]), styles["BodyText"]))
    story.append(Paragraph("Interpretation and limitations", styles["Heading2"]))
    story.append(Paragraph(escape(report["scope_note"]), styles["BodyText"]))
    story.append(Paragraph(escape(remediation["limitations"]), styles["BodyText"]))
    story.append(Paragraph(escape(lifecycle["limitations"]), styles["BodyText"]))
    story.append(Paragraph(escape(posture["limitations"]), styles["BodyText"]))
    doc.build(story)
    from fastapi.responses import Response
    return Response(content=buffer.getvalue(), media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=sqlguard-executive-security-summary.pdf"})


@app.get("/api/v2/analytics/lifecycle")
def analytics_lifecycle_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Summarise recorded resolution/reopen events and remediation timing in one workspace."""
    workspace_id = context["workspace_id"]
    events = db.execute(
        select(
            FindingEvent.finding_id, FindingEvent.previous_status,
            FindingEvent.new_status, FindingEvent.created_at,
            Finding.title, Finding.severity, Finding.module, Finding.target_id,
            Target.name,
        )
        .join(Finding, Finding.id == FindingEvent.finding_id)
        .join(Target, Target.id == Finding.target_id)
        .where(FindingEvent.workspace_id == workspace_id)
        .order_by(FindingEvent.created_at.asc(), FindingEvent.id.asc())
    ).all()
    state = {}
    reopened = []
    resolution_durations = []
    resolved_count = 0
    for row in events:
        finding_id, previous, new, created_at, title, severity, module, target_id, target_name = row
        if finding_id not in state:
            state[finding_id] = {"resolved_at": None, "was_resolved": False}
        item = state[finding_id]
        if new == "resolved" and previous in {"open", "confirmed"}:
            resolved_count += 1
            item["resolved_at"] = created_at
            item["was_resolved"] = True
        elif new in {"open", "confirmed"} and previous == "resolved" and item["was_resolved"]:
            reopened.append({
                "finding_id": finding_id, "title": title, "severity": severity,
                "module": module, "target_id": target_id, "target_name": target_name,
                "reopened_at": created_at.isoformat() if created_at else None,
                "resolved_at": item["resolved_at"].isoformat() if item["resolved_at"] else None,
            })
            item["resolved_at"] = None
            item["was_resolved"] = False

    remediation_rows = db.execute(
        select(
            FindingRemediation.status, FindingRemediation.created_at,
            FindingRemediation.updated_at, FindingRemediation.due_date,
        ).where(FindingRemediation.workspace_id == workspace_id)
    ).all()
    durations = []
    for status, created_at, updated_at, due_date in remediation_rows:
        if status in {"verified", "rejected"} and created_at and updated_at:
            durations.append(max(0.0, (updated_at - created_at).total_seconds() / 86400))
    return {
        "finding_status_transitions": len(events),
        "resolution_transitions_recorded": resolved_count,
        "reopened_after_resolution": len(reopened),
        "reopened_findings": reopened,
        "remediation_plans_total": len(remediation_rows),
        "remediation_plans_decided": len(durations),
        "mean_days_to_remediation_decision": round(sum(durations) / len(durations), 2) if durations else None,
        "limitations": "Reopen detection is based on status transitions for the same finding record only; a newly created finding with a similar fingerprint is not automatically linked. Remediation decision timing measures plan creation to last update for currently verified/rejected plans, not proven fix time or full SLA performance. Missing historical events cannot be reconstructed.",
    }


@app.get("/api/v2/analytics/recurrence")
def analytics_recurrence_v2(
    target_id: str | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=5000),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Group recorded findings across assessments using a transparent location/rule fingerprint."""
    filters = [Finding.workspace_id == context["workspace_id"]]
    if target_id:
        filters.append(Finding.target_id == target_id)
    rows = db.execute(
        select(
            Finding.id, Finding.target_id, Target.name, Finding.assessment_id,
            Finding.rule_id, Finding.title, Finding.severity, Finding.confidence,
            Finding.module, Finding.filename, Finding.line, Finding.status,
            Finding.created_at,
        )
        .join(Target, Target.id == Finding.target_id)
        .where(*filters)
        .order_by(Finding.created_at.desc(), Finding.id.desc())
        .limit(limit)
    ).all()
    rows.reverse()
    grouped = {}
    for row in rows:
        (
            finding_id, item_target_id, target_name, assessment_id, rule_id,
            title, severity, confidence, module, filename, line, status, created_at,
        ) = row
        fingerprint = (item_target_id, rule_id, module, filename, line)
        item = grouped.setdefault(fingerprint, {
            "fingerprint": {
                "target_id": item_target_id, "rule_id": rule_id,
                "module": module, "filename": filename, "line": line,
            },
            "target_name": target_name,
            "title": title,
            "severity": severity,
            "confidence": confidence,
            "observations": [],
            "_assessment_ids": set(),
            "_statuses": {},
        })
        item["observations"].append({
            "finding_id": finding_id,
            "assessment_id": assessment_id,
            "status": status,
            "created_at": created_at.isoformat() if created_at else None,
        })
        if assessment_id:
            item["_assessment_ids"].add(assessment_id)
        item["_statuses"][status] = item["_statuses"].get(status, 0) + 1

    findings = []
    for item in grouped.values():
        assessment_ids = item.pop("_assessment_ids")
        status_counts = item.pop("_statuses")
        observations = item["observations"]
        recurrence_count = len(assessment_ids)
        item["assessments_observed"] = recurrence_count
        item["observations_total"] = len(observations)
        item["recurrence"] = "recurring" if recurrence_count >= 2 else "single_observation"
        item["first_seen"] = observations[0]["created_at"]
        item["last_seen"] = observations[-1]["created_at"]
        item["latest_status"] = observations[-1]["status"]
        item["status_counts"] = status_counts
        findings.append(item)
    findings.sort(
        key=lambda item: (
            item["recurrence"] != "recurring",
            -item["assessments_observed"],
            item["target_name"].lower(),
            item["fingerprint"]["filename"].lower(),
            item["fingerprint"]["line"],
        )
    )
    recurring = sum(1 for item in findings if item["recurrence"] == "recurring")
    return {
        "records_considered": len(rows),
        "finding_fingerprints": len(findings),
        "recurring_fingerprints": recurring,
        "single_observation_fingerprints": len(findings) - recurring,
        "findings": findings,
        "fingerprint_definition": "Same workspace target, rule ID, module, filename, and line number. This is a deterministic heuristic, not semantic code matching.",
        "limitations": "Only stored findings within the query limit are considered. Line moves, file renames, code refactors, and rule changes can split one underlying issue into separate fingerprints. Repeated observations do not prove that a prior remediation failed unless the finding lifecycle and code context are independently reviewed.",
    }


@app.get("/api/v2/analytics/posture")
def analytics_posture_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Workspace target/module posture using transparent active-finding triage weights."""
    workspace_id = context["workspace_id"]
    severity_weights = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 0}
    confidence_weights = {"high": 1.0, "medium": 0.75, "low": 0.5}
    targets = db.scalars(
        select(Target).where(Target.workspace_id == workspace_id)
        .order_by(Target.name.asc())
    ).all()
    rows = db.execute(
        select(
            Finding.target_id, Finding.module, Finding.severity,
            Finding.status, Finding.confidence, func.count(Finding.id),
        ).where(Finding.workspace_id == workspace_id)
        .group_by(Finding.target_id, Finding.module, Finding.severity, Finding.status, Finding.confidence)
    ).all()
    by_target = {}
    for target in targets:
        by_target[target.id] = {
            "target_id": target.id,
            "name": target.name,
            "hostname": target.hostname,
            "environment": target.environment,
            "findings_total": 0,
            "active_findings": 0,
            "risk_points": 0.0,
            "by_severity": {key: 0 for key in severity_weights},
            "modules": {},
        }
    for target_id, module, severity, status, confidence, count in rows:
        item = by_target.get(target_id)
        if item is None:
            continue
        item["findings_total"] += count
        item["by_severity"][severity] += count
        module_item = item["modules"].setdefault(module, {
            "findings_total": 0, "active_findings": 0, "risk_points": 0.0,
            "by_severity": {key: 0 for key in severity_weights},
        })
        module_item["findings_total"] += count
        module_item["by_severity"][severity] += count
        if status in {"open", "confirmed"}:
            points = severity_weights[severity] * confidence_weights[confidence] * count
            item["active_findings"] += count
            item["risk_points"] += points
            module_item["active_findings"] += count
            module_item["risk_points"] += points
    results = list(by_target.values())
    for item in results:
        item["risk_points"] = round(item["risk_points"], 2)
        item["modules"] = {
            name: {**values, "risk_points": round(values["risk_points"], 2)}
            for name, values in sorted(item["modules"].items())
        }
    results.sort(key=lambda item: (-item["risk_points"], -item["active_findings"], item["name"].lower()))
    return {
        "targets_total": len(results),
        "targets_with_active_findings": sum(1 for item in results if item["active_findings"]),
        "targets": results,
        "formula": "Active findings only: severity weight × confidence factor; critical 10, high 7, medium 4, low 2, info 0; high confidence 1.0, medium 0.75, low 0.5.",
        "limitations": "Heuristic triage only. Scores are not CVSS, exploitability proof, business impact, or compliance ratings. Findings originate from passive/source-review records; a target with zero findings has not thereby been proven secure.",
    }


@app.get("/api/v2/audit")
def audit_log_v2(
    action: str | None = Query(default=None, max_length=120),
    resource_type: str | None = Query(default=None, max_length=40),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    filters = [AuditEvent.workspace_id == context["workspace_id"]]
    if action:
        filters.append(AuditEvent.action.ilike("%" + action + "%"))
    if resource_type:
        filters.append(AuditEvent.resource_type == resource_type)
    rows = db.scalars(
        select(AuditEvent).where(*filters).order_by(AuditEvent.created_at.desc()).limit(limit).offset(offset)
    ).all()
    return [{
        "id": item.id,
        "action": item.action,
        "resource_type": item.resource_type,
        "resource_id": item.resource_id,
        "created_at": item.created_at.isoformat() if item.created_at else None,
    } for item in rows]


@app.post("/api/v2/worker/jobs/{job_id}/retry")
def retry_worker_job_v2(
    job_id: str,
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Manually requeue one terminally failed job; never changes its approved scope."""
    require_role(context, "owner", "admin")
    job = db.scalar(select(WorkerJob).where(
        WorkerJob.id == job_id,
        WorkerJob.workspace_id == context["workspace_id"],
    ))
    if job is None:
        raise HTTPException(404, "Worker job not found")
    if job.status != "failed":
        raise HTTPException(409, "Only failed jobs can be manually retried")
    assessment = db.scalar(select(Assessment).where(
        Assessment.id == job.assessment_id,
        Assessment.workspace_id == context["workspace_id"],
    ))
    if assessment is None:
        raise HTTPException(409, "Associated assessment is unavailable")
    if assessment.status == "cancelled":
        raise HTTPException(409, "Cancelled assessments cannot be retried")
    previous_attempts = job.attempt_count
    job.status = "queued"
    job.attempt_count = 0
    job.available_at = datetime.now(timezone.utc)
    job.finished_at = None
    job.lease_owner = None
    job.lease_token = None
    job.lease_expires_at = None
    assessment.status = "queued"
    record_audit(
        db, context, "worker_job_manually_retried", "worker_job", job.id,
        {"previous_attempt_count": previous_attempts, "job_type": job.job_type},
    )
    db.commit()
    db.refresh(job)
    return {
        "id": job.id,
        "assessment_id": job.assessment_id,
        "status": job.status,
        "attempt_count": job.attempt_count,
        "max_attempts": job.max_attempts,
        "message": "Job requeued. The worker will repeat the same passive metadata preflight; no target network probes are performed.",
    }


@app.get("/api/v2/worker/health")
def worker_health_v2(
    context: dict[str, Any] = Depends(authenticated_context),
    db: Session = Depends(get_db),
):
    """Workspace queue metrics plus privacy-preserving global worker fleet counts."""
    now = datetime.now(timezone.utc)
    stale_before = now - timedelta(seconds=90)
    online_workers = db.scalar(select(func.count()).select_from(WorkerInstance).where(
        WorkerInstance.status == "online",
        WorkerInstance.last_seen_at >= stale_before,
    )) or 0
    stale_workers = db.scalar(select(func.count()).select_from(WorkerInstance).where(
        WorkerInstance.status == "online",
        WorkerInstance.last_seen_at < stale_before,
    )) or 0
    grouped = db.execute(
        select(WorkerJob.status, func.count(WorkerJob.id))
        .where(WorkerJob.workspace_id == context["workspace_id"])
        .group_by(WorkerJob.status)
    ).all()
    queue_counts = {status: count for status, count in grouped}
    latest = db.scalars(
        select(WorkerJob)
        .where(WorkerJob.workspace_id == context["workspace_id"])
        .order_by(WorkerJob.created_at.desc())
        .limit(10)
    ).all()
    return {
        "worker_fleet": {
            "online": online_workers,
            "stale": stale_workers,
            "heartbeat_timeout_seconds": 90,
        },
        "workspace_queue": {
            "queued": queue_counts.get("queued", 0),
            "running": queue_counts.get("running", 0),
            "completed": queue_counts.get("completed", 0),
            "failed": queue_counts.get("failed", 0),
            "cancelled": queue_counts.get("cancelled", 0),
        },
        "recent_jobs": [{
            "id": job.id,
            "assessment_id": job.assessment_id,
            "type": job.job_type,
            "status": job.status,
            "attempt_count": job.attempt_count,
            "max_attempts": job.max_attempts,
            "created_at": job.created_at.isoformat() if job.created_at else None,
            "heartbeat_at": job.heartbeat_at.isoformat() if job.heartbeat_at else None,
            "finished_at": job.finished_at.isoformat() if job.finished_at else None,
            "last_error": job.last_error,
        } for job in latest],
    }


@app.get("/api/health")
def health():
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}

@app.get("/api/health/database")
def database_health():
    engine = get_engine()
    if engine is None:
        return {"status": "not_configured", "configured": False}
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return {"status": "ok", "configured": True}
    except SQLAlchemyError:
        return {"status": "unavailable", "configured": True}


@app.post("/api/targets", status_code=201)
def create_target(payload: TargetIn):
    host = normalize_hostname(urlparse(str(payload.url)).hostname or "")
    scope = payload.scope_hosts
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



@app.post("/api/reviews/source", status_code=201)
def create_source_review(payload: SourceReviewIn):
    if payload.target_id not in TARGETS:
        raise HTTPException(404, "Target not found")
    results = review_source(payload.source, payload.filename, payload.module)
    for finding in results:
        finding["target_id"] = payload.target_id
    if len(FINDINGS) + len(results) > 5000:
        raise HTTPException(429, "Finding store limit reached; clear or persist findings before retrying")
    FINDINGS.extend(results)
    log_event("source_review_completed", payload.target_id)
    return {
        "target_id": payload.target_id,
        "filename": payload.filename,
        "module": payload.module,
        "status": "completed",
        "findings_count": len(results),
        "findings": results,
        "message": "Passive source-pattern review completed. This is heuristic triage, not proof of exploitability.",
    }


@app.get("/api/findings")
def list_findings(
    target_id: str | None = None,
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low|info)$"),
    status: str | None = Query(default=None, pattern="^(open|confirmed|false_positive|resolved)$"),
    module: str | None = Query(default=None, pattern="^(general|sportsbook|casino|player_management|wallet|payments|bonus_engine|backoffice|api)$"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    items = FINDINGS
    if target_id:
        items = [item for item in items if item.get("target_id") == target_id]
    if severity:
        items = [item for item in items if item.get("severity") == severity]
    if status:
        items = [item for item in items if item.get("status") == status]
    if module:
        items = [item for item in items if item.get("module") == module]
    total = len(items)
    return {"items": items[offset:offset + limit], "total": total, "limit": limit, "offset": offset}


@app.patch("/api/findings/{finding_id}")
def update_finding_status(finding_id: str, payload: FindingStatusIn):
    finding = next((item for item in FINDINGS if item["id"] == finding_id), None)
    if finding is None:
        raise HTTPException(404, "Finding not found")
    previous = finding["status"]
    finding["status"] = payload.status
    finding["updated_at"] = datetime.now(timezone.utc).isoformat()
    log_event("finding_status_changed:" + previous + "_to_" + payload.status, finding.get("target_id"))
    return finding


@app.get("/api/audit")
def audit_log():
    return AUDIT[-100:]

@app.post("/api/tools/redact")
def redact_text(payload: dict[str, str]):
    text = payload.get("text", "")
    if not isinstance(text, str):
        raise HTTPException(422, "text must be a string")
    return {"redacted": redact(text)}
