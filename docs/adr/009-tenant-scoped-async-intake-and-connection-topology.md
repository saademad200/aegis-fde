# ADR-009: Tenant-Scoped Async Intake, RLS-Safe Worker, and Connection Topology

- **Status:** Accepted
- **Date:** 2026-12-08
- **Builds on:** ADR-002 (unified Postgres), ADR-004 (transactional outbox), ADR-006 ($0 hosting)

## Context
ADR-004 chose a Postgres outbox, but it did not say how a worker claims jobs when every tenant
table has `FORCE ROW LEVEL SECURITY`. It also did not say how the process reaches a free-tier
database that drops idle connections and sits behind a connection pooler. Three things force
the decision:

1. **RLS is per transaction.** `app.current_org_id` is set with `set_config(..., true)` and
   reset at commit. A global "claim the oldest job" query run as the app role returns zero
   rows, and running it as a BYPASSRLS role would void the whole isolation model.
2. **No transaction may span an LLM call.** Provider calls take 1–30 s. Holding a row lock or
   an open transaction across them exhausts a 4-connection pool. It also leaves locks behind
   when Render Free recycles the container.
3. **Free-tier networking.** Supabase Free's direct connection is IPv6-only, so IPv4 hosts
   such as Render must use the Session pooler on port 5432. Neon's pooled endpoints are
   PgBouncer in transaction mode, which breaks server-side prepared statements.

## Decision
- **Intake** (`POST /api/v1/triage`) checks the size cap, then the HMAC over the raw bytes,
  then parses with Pydantic, then applies the per-tenant token bucket. It then runs one
  `tenant_transaction` that inserts `idempotency_keys` (ON CONFLICT DO NOTHING),
  `workflow_runs` and `outbox_jobs`, and returns `202 {run_id}`.
- **Worker** is an asyncio task owned by the FastAPI lifespan. It reads the tenant registry
  (`organizations`, which holds no tenant data) and visits tenants round-robin. For each tenant
  it opens a tenant transaction and claims up to 5 jobs with `FOR UPDATE SKIP LOCKED`. The claim
  marks the rows `processing`, increments `attempts` and **commits before any LLM work**. The
  outcome is then written in a second short tenant transaction, together with the
  ledger event.
- **Failure handling:** exponential backoff with full jitter, `U(0, min(300 s, 2^attempt))`.
  After 5 attempts the job goes to `dead` and the run to `FAILED`. Rows stuck in `processing`
  longer than 300 s, which means the process crashed after a claim, are requeued by a
  maintenance pass every 30 cycles. That pass also purges expired idempotency keys.
- **Indexes:** claims use `idx_outbox_poll_tenant (organization_id, next_run_at, id) WHERE
  status = 'pending'` (migration 003), so a tenant never walks a neighbour's backlog.
- **Connections:** one `psycopg_pool.AsyncConnectionPool` per process with `min_size=1`,
  `max_size=4` and `prepare_threshold=None`, so it is safe behind PgBouncer or Supavisor.
  `check_connection` runs on checkout because free tiers drop idle connections. A `configure`
  hook registers pgvector and sets `search_path = public, extensions`. The login role is a
  `NOBYPASSRLS` member of `aegis_app`, and startup refuses superuser or BYPASSRLS roles.
- **Single process:** the web server and the worker share one container. Render Free offers
  no free background workers, and ADR-001 already prefers a modular monolith.

## Alternatives Considered
- **One BYPASSRLS "worker" role that claims globally.** Rejected: one compromised query path
  would then read every tenant's data, and the startup guard could no longer be absolute.
- **`SECURITY DEFINER` claim function.** Rejected for now: it is correct, but it moves the
  logic into PL/pgSQL that is harder to test and review. Reconsider if the tenant count grows
  enough that round-robin polling costs too much (see Exit Strategy).
- **Hold the claim transaction open while the LLM runs.** Rejected because of decision
  point 2 above.
- **`LISTEN/NOTIFY` wakeups (suggested in ADR-004).** Deferred. They do not work through
  transaction-mode poolers, and a 2 s poll already meets the latency budget (the poll is a
  partial-index probe, about 0.15 ms).

## Tradeoffs
- **Pros:** Isolation is enforced by Postgres even for background work. A crash anywhere
  loses no work: claim, retry and dead letter are all durable. Replays are idempotent.
  Connections stay at 4 or fewer per process.
- **Cons:** Each poll cycle costs one registry read plus one claim per tenant, so the cost is
  O(tenants) per cycle. Queue wait is at least the poll interval. The in-process token
  bucket is per instance, so N replicas allow N times the rate.

## Exit Strategy
- More than 200 tenants, or poll cycles above 1 s: switch to a `SECURITY DEFINER` function
  that returns the tenant ids with pending work, or keep a `tenants_with_work` table up to
  date with a trigger.
- More than 20 jobs/s sustained, or p99 queue wait above 5 s: this is ADR-004's exit. Move to
  a dedicated worker service with SQS or Redis Streams.
- More than one API replica: move the rate limits to Postgres (an advisory-locked counter
  row) or to Redis.
