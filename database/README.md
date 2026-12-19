# PostgreSQL setup and access model

SQLGuard AI's PostgreSQL baseline is in `database/schema.sql`.

## Tables

- `app_users`: login identities; store only an Argon2id password hash, never a plaintext password.
- `workspaces`: tenant boundary.
- `workspace_members`: membership and RBAC role (`owner`, `admin`, `analyst`, `viewer`).
- `targets` and `target_scope_hosts`: approved application inventory and exact host allowlist.
- `assessments`: passive/source-review job records and lifecycle.
- `findings`: severity, confidence, triage state, redacted evidence and remediation.
- `audit_events`: actor, action, resource and redacted metadata.

## Provisioning

1. Create a managed PostgreSQL database (Neon or Supabase free tiers are suitable for a development evaluation; review their current limits and backups before production use).
2. Apply `database/schema.sql` using a migration/admin connection.
3. Create a separate least-privilege runtime database role. Do not run the application as the schema owner.
4. Add the provider's pooled connection string as Vercel `DATABASE_URL`; use TLS and provider-supported pool settings.
5. Keep credentials in Vercel Environment Variables, never in GitHub.
6. Back up the database and test restore before storing real assessment records.

## RBAC policy

| Action | Owner | Admin | Analyst | Viewer |
|---|---:|---:|---:|---:|
| View workspace data | Yes | Yes | Yes | Yes |
| Register/edit targets | Yes | Yes | Yes | No |
| Request passive review | Yes | Yes | Yes | No |
| Triage findings | Yes | Yes | Yes | No |
| Manage members/roles | Yes | Yes | No | No |
| Delete workspace | Yes | No | No | No |

Enforce membership and role checks on every API request, not only in the browser. Deny by default.

## Current integration status

The repository includes Alembic migration infrastructure, SQLAlchemy identity/workspace models, database-backed `/api/auth/register` and `/api/auth/login`, short-lived JWT access tokens, Argon2id password hashing, `/api/auth/me`, and `/api/workspaces`. Existing targets, assessments, findings and audit endpoints are still process-memory based and are not yet protected by workspace RBAC. Do not treat authentication on these new identity endpoints as application-wide protection. Do not enter real customer data or treat this schema commit as a completed authentication release. The API integration, migrations/versioning, password hashing, login/session handling, tenant filters and automated access-control tests remain required.


## Runtime connection check

Set `DATABASE_URL` in the deployment environment, then call `GET /api/health/database`. The endpoint returns only whether the database is configured and reachable; it never returns the connection string. The application does not create production tables automatically. Apply the schema/migrations separately using a privileged migration role.


## Apply migrations

Configure `DATABASE_URL` and run:

```bash
python -m alembic upgrade head
```

The initial migration creates identity and workspace tables only. It does not yet migrate target, assessment, finding or audit records. CI smoke-tests the migration against SQLite; production PostgreSQL provisioning still requires a controlled migration run and backup.


## Workspace-scoped operational API v2

Migration `0002_workspace_records` adds persistent workspace-scoped targets, assessment intents, findings and audit events. Apply migrations with:

```bash
python -m alembic upgrade head
```

The authenticated API is available under `/api/v2`:
- `POST/GET /api/v2/targets`
- `POST /api/v2/assessments`
- `POST /api/v2/reviews/source`
- `GET /api/v2/findings`
- `PATCH /api/v2/findings/{finding_id}`
- `GET /api/v2/audit`

Every v2 query is scoped to the workspace resolved from the signed token and checked against current database membership. Owner/admin roles can register targets; owner/admin/analyst roles can request passive assessments, submit source reviews and triage findings. Viewers are read-only. Source review is passive text analysis; assessment requests are persisted but no scanner worker runs.

The earlier unversioned endpoints remain a local/demo compatibility surface and still use process memory. Do not expose them to production traffic. A later release must remove or disable them and update the dashboard to use the authenticated v2 API.
