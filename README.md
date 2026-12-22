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

The repository is linked to the `sqlguard-ai` Vercel project and deploys automatically from `main`. Vercel detects the FastAPI application at `api/index.py`; `pyproject.toml` declares the runtime dependencies used by the serverless function. The ASGI application exports `app` from `api/index.py`.

Required Vercel Project Environment Variables (Production and Preview as appropriate):

- `APP_ENV=production` — disables the legacy in-memory demo routes.
- `DATABASE_URL` — durable PostgreSQL connection string using a SQLAlchemy-compatible PostgreSQL URL. Vercel serverless instances must not use local SQLite for persistent application data.
- `SESSION_SECRET` — long, randomly generated secret used to sign access tokens. Keep it private and rotate it deliberately.

After adding the database environment variable, run `python -m alembic upgrade head` against that PostgreSQL database from a trusted deployment/migration environment. Do not run schema migrations on every serverless cold start. `/api/health` checks application availability and `/api/health/database` reports database configuration/connectivity. Registration, login and workspace APIs require the PostgreSQL database; without it, the app can render but authenticated workspace features return a service-unavailable response.

Never commit secrets, paste them into source control, or store them in build logs. Vercel Git integration automatically creates deployments from pushes; inspect the deployment and smoke-test `/`, `/api/health`, `/docs` and the database health endpoint after each release.

## Worker

Deploy `worker/` as a container to a long-running worker host. It is intentionally not bundled as a Vercel Function. Keep worker network egress allowlisted and restrict it to approved staging/lab targets.

## Database foundation

The initial PostgreSQL schema and RBAC policy are in `database/schema.sql` and `database/README.md`. They define workspaces, users, memberships, targets, assessment records, findings and audit events.

**Important:** The API includes Alembic migrations, database-backed registration/login, Argon2id password hashing, short-lived JWTs, and authenticated workspace-scoped operational API v2 endpoints. The unversioned legacy endpoints remain in-memory demo routes and must not be exposed to production traffic.

### Authentication hardening

The current authentication migration adds a persistent failed-login counter, a 15-minute account lock after five consecutive failed password attempts, and a per-user token version. Successful login clears the failed-attempt counter. `POST /api/auth/logout` increments the token version and revokes all previously issued access tokens for that account; `POST /api/auth/change-password` verifies the current password, updates the Argon2id hash, and revokes existing sessions. Users must sign in again after password change or logout.

The lockout is account-based and stored in PostgreSQL, so it survives serverless instance changes. It is not a substitute for edge/IP rate limiting, CAPTCHA or monitoring. Password recovery and email verification are not implemented because no verified email delivery provider is configured.

### Workspace administration

The authenticated console is available at `/api/console`. Workspace owners can list members, add an already-registered SQLGuard account by email, change its workspace role, and remove membership through the `/api/v2/members` endpoints. The last owner cannot be demoted or removed. Members can switch between workspaces they already belong to using `POST /api/workspaces/{workspace_id}/switch`, which issues a new short-lived workspace-scoped access token.

This release does not send email invitations to people who have not registered. An owner can add only an active existing account. Membership changes take effect on subsequent authenticated requests because membership is checked against the database on each request. Audit events support action and resource-type filters with bounded pagination.

## Roadmap

1. Enforce authentication and workspace RBAC on target, assessment, source-review, finding and audit endpoints.
2. Move targets/findings/audit records into workspace-scoped PostgreSQL tables and add tenant-isolation tests.
3. Add login throttling, account recovery and session revocation before production exposure.
3. Add tenant-isolation and permission tests.
4. Build safe passive source review and findings/remediation workflows.
5. Integrate a separately hosted worker for explicitly approved lab/staging assessments.


## Authenticated workspace API v2

After configuring `DATABASE_URL` and `SESSION_SECRET`, apply migrations using `python -m alembic upgrade head`. Register a user with `POST /api/auth/register`, then pass the returned bearer token to the `/api/v2` endpoints. API v2 persists targets, assessment intents, source-review findings and audit events in PostgreSQL and scopes every query to the authenticated workspace. See [database/README.md](database/README.md) for role permissions and migration details.

The legacy unversioned routes remain for local demo compatibility only. Disable them or place the app behind an explicit production route policy before public deployment.


### Assessment lifecycle controls

The authenticated workspace API now supports listing and viewing persisted assessment requests:

- `GET /api/v2/assessments` supports target/status filters and bounded pagination.
- `GET /api/v2/assessments/{assessment_id}` returns a workspace-scoped assessment.
- `POST /api/v2/assessments/{assessment_id}/cancel` cancels a request only while it remains queued.
- Cancellation is recorded in the workspace audit log.
- Requests cannot be marked running or completed by these endpoints. No scanner worker is connected, and no network probes are sent.


### Redacted evidence and assessment reports

The authenticated API now supports workspace-scoped evidence records and report exports:

- `POST /api/v2/evidence` records a note, snippet, or metadata item linked to an assessment and/or finding.
- `GET /api/v2/evidence` lists evidence with optional assessment/finding filters and bounded pagination.
- Evidence content is redacted before persistence and capped at 4,000 stored characters. Submitted evidence is limited to 10,000 characters.
- `GET /api/v2/assessments/{assessment_id}/report` returns a JSON report; add `?format=csv` for a CSV download.
- Reports include target authorisation reference, assessment metadata, finding severity summary, findings and linked evidence.
- All report and evidence queries are scoped to the authenticated workspace.

Evidence is not a raw packet capture facility. Do not submit passwords, live tokens, payment data, personal data, or production customer records. Redaction is pattern-based and must not be treated as a guarantee that every secret or personal identifier is detected.


### Worker queue foundation (control-plane only)

Migration `0005_worker_jobs` adds a persistent PostgreSQL-backed job table. The reusable queue primitives are in `worker/queue.py`:

- Claims one eligible job using a database row lock (`SKIP LOCKED` on PostgreSQL), with a bounded lease and unique lease token.
- Supports worker heartbeats, completion, bounded retries with backoff, and terminal failure after the configured attempt limit.
- Expired running leases can be reclaimed; stale lease tokens cannot complete or mutate a job.
- Only `passive_preflight` and `source_review` job types are accepted. Arbitrary active probes are rejected.
- Jobs are workspace-scoped and tied to one assessment. No user-provided executable payload is stored.

This is queue infrastructure only. It is not yet connected to assessment creation, and no worker process, heartbeat service, or target network activity is enabled. PostgreSQL is required for reliable multi-worker row-lock semantics; SQLite is used only for functional tests. The worker must run as a separate long-lived service, never inside a Vercel Function.


### Passive preflight worker runtime

Assessment creation now inserts a `passive_preflight` job in the same database transaction as the assessment and audit event. Cancelling a queued assessment also cancels its queued job. The separate worker can be started with:

```bash
DATABASE_URL=postgresql+psycopg://... python -m worker.runtime
```

Use `python -m worker.runtime --once` to claim at most one job and exit. Set `WORKER_ID` to a stable, unique worker identifier when running multiple instances.

The current handler validates only persisted workspace, target, authorisation-reference and exact hostname-scope metadata. It does not resolve DNS or make HTTP requests. A completed assessment at this stage means **preflight metadata validation completed**, not that a SQL injection scan ran or that the target is vulnerability-free. PostgreSQL is required for reliable concurrent claims using row locks. Do not start the worker until migrations are applied and the worker's database role is provisioned with only the required permissions.


### Worker operations and monitoring

Migration `0006_worker_instances` adds a worker heartbeat registry. Each worker updates its heartbeat while polling the queue and marks itself offline during a graceful shutdown. A worker is considered stale by the API after 90 seconds without a heartbeat.

Authenticated `GET /api/v2/worker/health` returns privacy-preserving fleet counts (online/stale), workspace-scoped queue counts, and the latest ten jobs with attempt and failure information. The workspace console includes a Worker Operations panel for these metrics. Worker identifiers are not returned by the workspace endpoint.

The heartbeat is an operational liveness signal, not proof of task correctness. Abrupt process termination may leave a worker marked online until its heartbeat becomes stale. Queue/job metrics are scoped to the active workspace; fleet counts are aggregate only.


### Manual failed-job retry

Workspace owners and admins can manually requeue a terminally failed job with `POST /api/v2/worker/jobs/{job_id}/retry`. The action is workspace-scoped and audit-logged. It resets the attempt counter and lease fields, restores the associated non-cancelled assessment to queued, and preserves the previous error text for troubleshooting. Only failed jobs can be retried; running, queued, completed, and cancelled jobs are rejected. The retry repeats the same approved passive metadata preflight and does not enable target network activity. The console exposes this control beside failed jobs.


### Assessment intelligence and workspace analytics

Authenticated `GET /api/v2/analytics/overview` returns workspace-scoped target, assessment, source-review, evidence and finding totals, plus findings grouped by severity, disposition, confidence and module. It also returns assessment lifecycle counts.

The endpoint includes a transparent heuristic risk-points indicator for open and confirmed findings: severity weights (critical 10, high 7, medium 4, low 2, info 0) multiplied by confidence factors (high 1.0, medium 0.75, low 0.5). This is an internal triage aid only; it is not CVSS, an exploitability assessment, or a compliance score. The workspace console displays the metrics in its Assessment Intelligence panel. All underlying records are restricted to the authenticated workspace.


### Finding lifecycle history

Finding status changes are recorded as append-only, workspace-scoped lifecycle events. The authenticated endpoint `GET /api/v2/findings/{finding_id}/history` returns the creation event and subsequent status transitions in chronological order. Analysts can optionally attach a short note to a transition using `PATCH /api/v2/findings/{finding_id}` with `{"status":"confirmed","note":"Reviewed the source and confirmed the issue."}`. Re-submitting the current status is idempotent and does not create duplicate history. The workspace console exposes a **View lifecycle history** control on each finding.

Lifecycle history records workflow decisions; it does not independently prove exploitability or validate remediation. A finding marked resolved remains a human disposition until retesting evidence is available.


### Remediation management

Each finding can have one workspace-scoped remediation plan. The authenticated endpoint `GET /api/v2/findings/{finding_id}/remediation` retrieves it; `PUT /api/v2/findings/{finding_id}/remediation` creates or updates the assignee, due date, workflow status (`planned`, `in_progress`, `submitted`, `verified`, `rejected`) and notes. An assignee must be an active member of the same workspace. Analysts can plan and update remediation; only owners/admins can mark a plan verified or rejected. The workspace console exposes these controls on each finding.

Remediation verification is a human review disposition, not automated proof that a vulnerability is fixed. It does not automatically change the finding's own status. Validate the change with an authorised review and retain appropriate non-sensitive evidence before closing the finding.


### Remediation change history

Each meaningful remediation-plan creation or update is recorded as an append-only workspace-scoped event. The console exposes this history per finding, and the authenticated API is available at `GET /api/v2/findings/{finding_id}/remediation/history`. Re-saving an unchanged plan does not create a duplicate event. Events retain the before/after plan fields and actor identifier; access is limited to members of the finding's workspace. Apply Alembic migration `0009_finding_remediation_events` before using this endpoint.


### Remediation SLA intelligence

The authenticated workspace endpoint `GET /api/v2/analytics/remediation` reports current remediation-plan counts by status, active plans, overdue active plans, plans due within seven calendar days, unassigned active plans, and the share of plans currently marked verified or rejected. The console displays these metrics and up to 50 overdue items. The endpoint is workspace-scoped and requires authentication.

These are current-state indicators, not historical SLA-duration or effectiveness measurements. The decision-rate metric is the proportion of existing plans marked verified or rejected; it is not a success rate. The overdue count includes only planned, in-progress, and submitted plans with a due date before the current UTC date.


### Assessment and finding trend analytics

The authenticated endpoint `GET /api/v2/analytics/trends?days=30` provides weekly buckets for assessment and finding creation dates. The supported reporting windows are 7–180 days. The workspace console includes 30-, 90-, and 180-day views.

Assessment status counts are current snapshots of records created in the selected window; they are not historical status-at-week-end. Finding totals are based on finding creation dates. These trends describe activity recorded by SQLGuard AI and must not be represented as complete vulnerability coverage or proof of active scanning.


### Executive PDF assessment reports

Assessment reports support JSON, CSV, and PDF:
- `GET /api/v2/assessments/{assessment_id}/report?format=json`
- `GET /api/v2/assessments/{assessment_id}/report?format=csv`
- `GET /api/v2/assessments/{assessment_id}/report?format=pdf`

The PDF includes target and assessment metadata, finding severity distribution, finding details, recorded evidence, and remediation recommendations. The workspace console exposes a **Download executive PDF** action alongside JSON preview and CSV export. Access remains authenticated and workspace-scoped.

The report is based on existing passive/source-review records. It is not a penetration-test certificate, active exploit validation, compliance attestation, or proof that the target is free of SQL injection. Evidence redaction is pattern-based and is not guaranteed to remove every secret or personal data item.


### Target and module security posture

The authenticated workspace endpoint `GET /api/v2/analytics/posture` returns approved targets ranked by heuristic risk points from active recorded findings. Each target includes its hostname, environment, total and active finding counts, severity distribution, risk points, and module-level breakdowns. Targets with no recorded findings are included rather than omitted.

The workspace console displays this as **Target security posture**. The score uses the same severity and confidence weights documented in Assessment Intelligence. It is a triage aid only, not CVSS, exploitability proof, business impact, or a compliance rating. A zero-finding target has not thereby been proven secure; the current source-review capability is passive and does not run active SQL injection probes.


### Finding recurrence intelligence

The authenticated endpoint `GET /api/v2/analytics/recurrence` groups stored findings across assessments using a deterministic fingerprint of workspace target, rule ID, module, filename, and line number. It reports single-observation versus recurring fingerprints, assessment counts, first/last observation timestamps, and observed statuses. Optional `target_id` narrows the results; `limit` controls the number of recent finding records considered (1–5000).

The console includes a **Finding recurrence intelligence** panel. This is a heuristic comparison: file renames, line movement, code refactoring, and rule changes may split the same underlying issue into different fingerprints. Repeated observations alone do not prove that a remediation failed. Review source context and finding lifecycle before drawing that conclusion. The data reflects passive/source-review findings only.


### Security lifecycle intelligence

The authenticated endpoint `GET /api/v2/analytics/lifecycle` summarises recorded finding status transitions, counts findings moved from active to resolved, and detects a later transition from resolved back to open/confirmed for the same finding record. It also reports the number of remediation plans currently in verified/rejected states and the mean time from plan creation to its last update for those decided plans.

The console displays these metrics and the recorded reopen events. Reopen detection depends on status history for the same finding row; a newly created finding with a similar fingerprint is not automatically linked. Remediation decision timing is not proof of fix time, and verified is a human review disposition rather than automatic proof that a vulnerability is fixed. Missing historical events cannot be reconstructed.


### Remediation outcome intelligence and executive reporting

The authenticated endpoint `GET /api/v2/analytics/remediation-effectiveness` compares each workspace remediation plan's current workflow status with the current status of its linked finding. It reports verified plans linked to resolved findings, verified plans whose findings remain active, rejected plans, active findings without a verified plan, and breakdowns by module and target.

The authenticated endpoint `GET /api/v2/analytics/executive-report?format=json` returns a workspace-level JSON summary. Use `GET /api/v2/analytics/executive-report?format=pdf` to download the executive PDF summary. The console includes a **Remediation outcome intelligence** panel and a PDF download control.

These metrics are workflow correlations, not proof of remediation effectiveness or causality. A verified remediation is a human review disposition. The report summarises passive/source-review records and workflow metadata; it is not an active penetration test, exploit validation, compliance attestation, or proof that a target is secure.


### Developer workload and escalation analytics

The authenticated endpoint `GET /api/v2/analytics/team-workload` summarises current remediation assignments for active workspace members and unassigned plans. It reports active, overdue, and due-within-seven-days workload; status and active-finding severity breakdowns; and a limited plan decision timing measure. The console includes a **Developer workload & escalation** panel.

This endpoint is not a developer productivity or performance score. It reports current assignments and workflow states only; historical assignment changes, effort, code quality, and actual fix time are not inferred. Dates are evaluated in UTC.


### Security governance and risk prioritisation

The authenticated endpoint `GET /api/v2/analytics/governance` returns a workspace-scoped priority queue of active findings. It considers severity, confidence, overdue remediation, missing active remediation, unassigned work, upcoming due dates, and whether the target is marked production. The `limit` query parameter controls the returned queue size (1–500).

The console includes a **Security governance & priority queue** panel. The executive report now includes governance summary metrics and the prioritisation limitations. Scores are transparent workflow heuristics, not CVSS, exploitability, business-impact, or compliance ratings. No automatic status changes or notifications are triggered.


### Historical security posture snapshots

Migration `0010_security_posture_snapshots` adds persistent workspace-scoped posture snapshots. Workspace owners and admins can capture a point-in-time baseline with `POST /api/v2/analytics/snapshots`. Authenticated workspace members can view the recorded timeline with `GET /api/v2/analytics/snapshots?days=365&limit=100`.

Each snapshot stores target and assessment totals, total and active findings, severity distribution, heuristic risk points, remediation plan status counts, and overdue active remediation. The console includes a **Historical security posture** panel and a manual **Capture current posture snapshot** action.

Snapshots are manual and are not continuous monitoring. Historical posture before the first capture cannot be reconstructed. Compare snapshots as recorded point-in-time indicators; they do not prove exploitability, remediation effectiveness, or compliance. Migration 0010 must be applied to the configured database before using these endpoints.


### Historical posture change detection

The authenticated endpoint `GET /api/v2/analytics/monitoring` compares the two most recent workspace posture snapshots. It reports deltas in heuristic risk points, active finding totals, active severity counts, and overdue active remediation. It emits review alerts when risk points, critical/high findings, or overdue remediation increase. When only one snapshot exists, it asks for a second capture before comparison is possible.

The console's **Historical security posture** panel displays the comparison and generated alerts. Alerts are calculated on request; they are not scheduled notifications. The platform does not yet run automatic recurring snapshots, continuously monitor targets, or send email/chat notifications. Use the manual snapshot action to capture a new point-in-time record. Comparison metrics remain heuristic and do not establish exploitability, remediation effectiveness, or security compliance.


### Scheduled posture snapshots (Vercel Cron)

Vercel Cron is configured in `vercel.json` to call `GET /api/v2/internal/cron/posture-snapshots` daily at 03:00 UTC. Configure a strong, random `CRON_SECRET` environment variable in the Vercel project settings for the deployment environment. Vercel sends this value as a Bearer token to the cron endpoint; requests without the matching secret are rejected. Redeploy after adding the environment variable and cron configuration.

The job captures one workspace-scoped snapshot per workspace and marks each record with `capture_source: scheduled_cron`. The route does not send notifications or run active scans. Alert comparison remains request-driven through `GET /api/v2/analytics/monitoring`; persistent alert inboxes and email/chat delivery are not implemented. Confirm that the configured database has migration 0010 applied before enabling the cron.


### Persistent security alert centre

Migration `0011_security_alerts` adds a workspace-scoped alert inbox with deduplication fingerprints, severity, message, occurrence count, first/last seen timestamps, acknowledgement and resolution state.

- `POST /api/v2/alerts/evaluate` persists alerts from the latest two posture snapshots. Re-evaluating the same snapshot pair does not create duplicate alerts.
- `GET /api/v2/alerts?status=open&limit=100` lists workspace alerts.
- `PATCH /api/v2/alerts/{alert_id}` accepts `{"status":"acknowledged"}` or `{"status":"resolved"}`. Any workspace member may acknowledge; owners/admins may resolve.
- The console includes an Alert Centre with evaluation, acknowledgement and resolution controls.

The scheduled posture-snapshot cron now evaluates each newly captured snapshot against the previous workspace snapshot and persists resulting alerts automatically. Manual evaluation remains available. No email, Slack, SMS or push delivery is implemented yet. Configure and apply migration 0011 before using these endpoints.


### Notification preferences and delivery outbox

Migration `0012_notification_outbox` adds workspace-level notification preferences and an idempotent delivery outbox.

- `GET /api/v2/notifications/preferences` reads severity and channel preferences plus provider-configured booleans. Provider credentials are never returned.
- `PUT /api/v2/notifications/preferences` is owner/admin only. Supports minimum severity (`low`, `medium`, `high`, `critical`), email enablement/recipient, and Slack enablement.
- `GET /api/v2/notifications/deliveries` lists queued/sent/failed delivery records.
- `POST /api/v2/notifications/deliveries/{delivery_id}/retry` requeues a failed delivery (owner/admin only).

Configure provider secrets in the deployment environment, not in the database or browser:
- Slack: `SLACK_WEBHOOK_URL` (HTTPS Slack incoming webhook).
- SMTP: `SMTP_HOST`, optional `SMTP_PORT` (default 587), `SMTP_FROM`, optional `SMTP_USERNAME` and `SMTP_PASSWORD`. STARTTLS is required.

New alerts meeting the workspace threshold enqueue one delivery per enabled channel. Delivery is attempted by the authenticated Vercel Cron endpoint `GET /api/v2/internal/cron/notification-deliveries`, scheduled daily at 03:10 UTC (08:40 IST). Each batch processes at most 20 queued items; provider failures are recorded as failed and can be retried from the console. Configure `CRON_SECRET` as described above. This daily schedule is a low-frequency Hobby-compatible baseline, not near-real-time delivery. Apply migration 0012 before enabling the feature.


### Security risk intelligence

Authenticated, workspace-scoped `GET /api/v2/analytics/intelligence?days=90` provides:
- Historical heuristic risk-point trajectory from recorded posture snapshots.
- Daily first-to-latest risk movement and a 30-day straight-line extrapolation when at least two snapshots exist.
- Current target-level active finding counts, severity distribution and heuristic risk points.
- Finding recurrence based on recorded lifecycle transitions from `resolved` back to `open` or `confirmed`.

The dashboard displays snapshot count, daily movement, projected points, recurring finding count and target risk concentration. This is explainable descriptive analytics, not machine learning, probability, CVSS, exploitability evidence, or a guarantee of future risk. Similar findings created as separate records are not automatically matched. Snapshot history is required for movement estimates.


### Advanced security intelligence

GET /api/v2/analytics/advanced-intelligence returns workspace-scoped current-state indicators for:
- Active findings grouped by target environment and application module, including severity counts and existing heuristic risk points.
- Finding age buckets (0–7, 8–30, 31–90 and over 90 days), measured from finding record creation.
- Active remediation-plan age buckets using remediation-plan creation time, with overdue counts based on due dates earlier than the current date.
- Critical/high finding concentration by target, including each target's share of all active critical/high findings.

These are descriptive inventory and workflow metrics. They do not establish when an issue was first exposed, prove remediation effectiveness, estimate exploitability, or represent CVSS/business-impact scores. Results are scoped to the authenticated workspace.


### Security intelligence report exports

GET /api/v2/analytics/executive-report?format=pdf produces an executive PDF; ?format=json returns the structured report; and ?format=csv exports environment and module risk summaries, finding-age buckets, active-remediation age/overdue buckets, and critical/high target concentration. All exports are generated from the authenticated workspace's recorded data. The PDF and JSON also include the advanced intelligence metrics. These exports are descriptive summaries, not proof of exploitability, remediation effectiveness, or security compliance.


### Shared demo account

A shared SQLGuard demo identity is configured for the production project:

- Email: `demo@sqlguard.ai`
- Password: supplied through the sensitive Vercel variable `DEMO_PASSWORD`; never commit it or print it in logs.
- Workspace: `SQLGuard Demo Workspace`.

The account seeder is `scripts/seed_demo.py`. Run it once from a trusted environment after `DATABASE_URL` is configured and all Alembic migrations have been applied:

```bash
python scripts/seed_demo.py
```

The seeder is idempotent: if the email already exists, it leaves the existing password and account unchanged. It does not create database tables or run migrations. A successful Vercel deployment alone does not create the account; login remains unavailable until a durable PostgreSQL database is connected and the seeder has been run. Because this is a shared demo identity, do not store real customer data or secrets in its workspace, and rotate the password if it is exposed.


### Temporary demo login on Vercel

For the temporary single-instance demo, set `SQLGUARD_LOCAL_SQLITE=1`, `DEMO_EMAIL`, `DEMO_PASSWORD`, and a `SESSION_SECRET` of at least 32 bytes in the Vercel Production environment, then redeploy. The app creates its SQLite tables and demo owner account on startup. Vercel `/tmp` storage is ephemeral and instance-local; do not use this mode for real or persistent customer data.
