# SQLGuard AI Worker

This directory is reserved for the separately deployed long-running assessment worker. It is intentionally not deployed as a Vercel Function. Before enabling it, implement a queue consumer with signed job payloads, strict host/IP allowlists, DNS-rebinding protection, egress filtering, concurrency limits, cancellation, per-request timeouts, and redaction before persistence. Only run controlled checks against authorised staging or laboratory systems. The current Vercel API records assessment requests but does not execute probes.
