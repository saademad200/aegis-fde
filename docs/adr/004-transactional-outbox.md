# ADR-004: PostgreSQL Transactional Outbox vs. FastAPI BackgroundTasks / Celery

- **Status:** Accepted
- **Date:** 2026-12-07

## Context
Free-tier containers sleep or recycle unpredictably. In-memory task queues silently drop customer webhooks on process restart.

## Decision
Persist async jobs in `outbox_jobs` inside the same database transaction as `workflow_runs` and claim work with `SELECT ... FOR UPDATE SKIP LOCKED` backed by a partial index on `status = 'pending'`.

## Alternatives Considered
- **FastAPI `BackgroundTasks`:** Rejected because in-memory tasks vanish on container sleep/crash.
- **Redis + Celery:** Rejected to avoid extra broker hosting costs and operational overhead at $0 budget.

## Tradeoffs
- **Pros:** Crash-safe durability, zero duplicate active runs via partial unique index, $0 broker cost.
- **Cons:** 1 to 3 second polling latency. Mitigated via PostgreSQL `LISTEN/NOTIFY` wakeups.

## Exit Strategy
Move to SQS or Redis Streams with a dedicated worker pool once sustained throughput exceeds 20 jobs/sec or p99 queue wait exceeds 5 seconds.
