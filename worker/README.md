# SQLGuard AI Worker

This directory is reserved for the separately deployed long-running assessment worker. It is intentionally not deployed as a Vercel Function. Before enabling it, implement a queue consumer with signed job payloads, strict host/IP allowlists, DNS-rebinding protection, egress filtering, concurrency limits, cancellation, per-request timeouts, and redaction before persistence. Only run controlled checks against authorised staging or laboratory systems. The current Vercel API records assessment requests but does not execute probes.


## Persistent queue foundation

The database-backed queue primitives are implemented in `worker/queue.py` and the table is created by Alembic migration `0005_worker_jobs`.

Supported job types are limited to `passive_preflight` and `source_review`. The queue supports leased claims, heartbeat renewal, completion, bounded retries/backoff, and stale-token rejection. PostgreSQL row locking is used to coordinate concurrent workers. SQLite coverage exists for functional lifecycle tests, but SQLite is not a production multi-worker queue backend.

The queue is not wired into the API assessment lifecycle yet. No job processor, scanner, target network requests, or active SQL injection probes are implemented. A future worker runtime must remain isolated, use allowlisted authorised lab/staging targets, and implement the passive task handlers before queue consumption is enabled.


## Running the passive preflight worker

After applying migration `0005_worker_jobs`, configure `DATABASE_URL` and run:

```bash
python -m worker.runtime
```

For a one-job smoke run:

```bash
python -m worker.runtime --once
```

Set `WORKER_ID` to a unique stable identifier per worker. The API creates a passive preflight job transactionally when an assessment is requested; cancelling a queued assessment cancels its queued job.

The current handler checks only persisted assessment/target workspace association, authorisation reference, and exact hostname membership in the stored approved scope. It performs no DNS lookup, network connection, crawling, SQL execution, or injection testing. A completed assessment currently means preflight metadata validation completed, not a vulnerability scan. The worker must not be exposed as an HTTP endpoint. Use a separate long-running container with PostgreSQL row-lock support.


## Worker monitoring

Migration `0006_worker_instances` adds a heartbeat registry. The runtime records a heartbeat each polling cycle and records its last claimed job. On graceful Ctrl+C or one-shot exit, the worker marks itself offline. Abrupt termination is detected as stale after 90 seconds.

The authenticated workspace endpoint `GET /api/v2/worker/health` returns aggregate fleet online/stale counts and current-workspace job counts/recent job details. The console renders these values in its Worker Operations panel. It deliberately does not expose worker identifiers across workspaces.


### Manual failed-job retry

Workspace owners and admins can manually requeue a terminally failed job with `POST /api/v2/worker/jobs/{job_id}/retry`. The action is workspace-scoped and audit-logged. It resets the attempt counter and lease fields, restores the associated non-cancelled assessment to queued, and preserves the previous error text for troubleshooting. Only failed jobs can be retried; running, queued, completed, and cancelled jobs are rejected. The retry repeats the same approved passive metadata preflight and does not enable target network activity. The console exposes this control beside failed jobs.


### Assessment intelligence and workspace analytics

Authenticated `GET /api/v2/analytics/overview` returns workspace-scoped target, assessment, source-review, evidence and finding totals, plus findings grouped by severity, disposition, confidence and module. It also returns assessment lifecycle counts.

The endpoint includes a transparent heuristic risk-points indicator for open and confirmed findings: severity weights (critical 10, high 7, medium 4, low 2, info 0) multiplied by confidence factors (high 1.0, medium 0.75, low 0.5). This is an internal triage aid only; it is not CVSS, an exploitability assessment, or a compliance score. The workspace console displays the metrics in its Assessment Intelligence panel. All underlying records are restricted to the authenticated workspace.
