# SQLGuard AI

Enterprise-oriented SQL injection security assessment for explicitly authorised applications, with an iGaming-focused risk model.

## Deployment architecture

- **Vercel:** FastAPI control plane and dashboard/API routes.
- **Worker runtime:** Separate container service for queued assessment tasks. Do not run persistent scans inside Vercel Functions.
- **Database/queue:** Managed PostgreSQL and Redis-compatible queue, configured through environment variables.

## Safety model

- Active checks are disabled by default.
- Assessments require a verified scope and an authorisation reference.
- The initial engine performs passive analysis and source-code pattern checks only.
- No database extraction, credential collection, destructive query execution, or out-of-scope crawling.
- Evidence is redacted before storage or AI processing.

## Local development

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn api.index:app --reload
```

Open `/` for the SQLGuard dashboard and `/docs` for the API schema. The dashboard supports scoped target registration, passive assessment requests, passive source-code review, and finding triage with module/severity/status filters. The API also exposes `/api/reviews/source` for bounded, passive source-pattern triage; no submitted source is executed, and the scanner worker is not connected yet. Findings can be filtered and paginated through `GET /api/findings?module=wallet&status=open&limit=50&offset=0`, and their triage status can be changed with `PATCH /api/findings/{finding_id}` using one of `open`, `confirmed`, `false_positive`, or `resolved`. These demo endpoints are not access-controlled and must not receive customer data.

## Tests

Install dependencies and run the regression suite:

```bash
pip install -r requirements.txt
pytest -q
```

GitHub Actions runs the same test suite on pushes and pull requests to `main`. The tests cover API health, dashboard delivery, exact hostname scope enforcement, hostname normalisation, credential rejection, excluded-path validation, passive assessment request behaviour, unknown target rejection, secret redaction, passive source-review detection/size limits, finding filters/pagination, status validation, audit logging, and dashboard source-review/triage controls.

## Vercel

Import this repository into Vercel and deploy with the default Python/FastAPI detection. The app exports `app` from `api/index.py`.

Configure `APP_ENV=production`, `DATABASE_URL`, and `SESSION_SECRET` in Vercel Project Environment Variables. `/api/health/database` reports whether the database is configured and can execute a simple connectivity check. Never commit secrets.

## Worker

Deploy `worker/` as a container to a long-running worker host. It is intentionally not bundled as a Vercel Function. Keep worker network egress allowlisted and restrict it to approved staging/lab targets.

## Database foundation

The initial PostgreSQL schema and RBAC policy are in `database/schema.sql` and `database/README.md`. They define workspaces, users, memberships, targets, assessment records, findings and audit events.

**Important:** The API now includes Alembic migration infrastructure, database-backed registration and login endpoints, Argon2id password hashing, short-lived signed access tokens, authenticated identity and workspace-list endpoints, and a database connectivity health check. Existing targets, findings and audit records still use in-memory stores and are not yet protected by workspace-level authorization. Do not use this release for real customer data or production security assessments. Do not use this release for real customer data or production security assessments. Do not use this release for real customer data or production security assessments.

## Roadmap

1. Enforce authentication and workspace RBAC on target, assessment, source-review, finding and audit endpoints.
2. Move targets/findings/audit records into workspace-scoped PostgreSQL tables and add tenant-isolation tests.
3. Add login throttling, account recovery and session revocation before production exposure.
3. Add tenant-isolation and permission tests.
4. Build safe passive source review and findings/remediation workflows.
5. Integrate a separately hosted worker for explicitly approved lab/staging assessments.
