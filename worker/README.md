# SQLGuard AI Worker

This directory is reserved for the separately deployed long-running assessment worker. It is intentionally not deployed as a Vercel Function. Before enabling it, implement a queue consumer with signed job payloads, strict host/IP allowlists, DNS-rebinding protection, egress filtering, concurrency limits, cancellation, per-request timeouts, and redaction before persistence. Only run controlled checks against authorised staging or laboratory systems. The current Vercel API records assessment requests but does not execute probes.


## Persistent queue foundation

The database-backed queue primitives are implemented in `worker/queue.py` and the table is created by Alembic migration `0005_worker_jobs`.

Supported job types are limited to `passive_preflight` and `source_review`. The queue supports leased claims, heartbeat renewal, completion, bounded retries/backoff, and stale-token rejection. PostgreSQL row locking is used to coordinate concurrent workers. SQLite coverage exists for functional lifecycle tests, but SQLite is not a production multi-worker queue backend.

The queue is not wired into the API assessment lifecycle yet. No job processor, scanner, target network requests, or active SQL injection probes are implemented. A future worker runtime must remain isolated, use allowlisted authorised lab/staging targets, and implement the passive task handlers before queue consumption is enabled.
