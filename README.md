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

Open `/docs` for the API schema and `/` for the service status.

## Vercel

Import this repository into Vercel and deploy with the default Python/FastAPI detection. The app exports `app` from `api/index.py`.

Configure `APP_ENV=production`, `DATABASE_URL`, and `SESSION_SECRET` in Vercel Project Environment Variables before enabling persistent features. Never commit secrets.

## Worker

Deploy `worker/` as a container to a long-running worker host. It is intentionally not bundled as a Vercel Function. Keep worker network egress allowlisted and restrict it to approved staging/lab targets.

## Roadmap

1. Target registration, authorisation and scope controls.
2. Sanitised endpoint inventory and source-code checks.
3. Safe assessment jobs and audit trails.
4. Findings, remediation tracking and report generation.
5. Dedicated worker integration and isolated test-lab support.
