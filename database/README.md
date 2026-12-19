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

This file is the database schema foundation only. The deployed MVP still uses process memory; it does **not** yet connect to PostgreSQL or enforce login/RBAC. Do not enter real customer data or treat this schema commit as a completed authentication release. The API integration, migrations/versioning, password hashing, login/session handling, tenant filters and automated access-control tests remain required.
