-- 003: tenant-leading partial index for per-tenant outbox claims (ADR-009).
--
-- claim_jobs() runs inside tenant_transaction(), so every claim carries the RLS predicate
-- organization_id = current tenant. idx_outbox_poll (next_run_at, id) has no tenant column:
-- a busy neighbour's pending rows are walked and filtered before this tenant's first match,
-- i.e. O(total pending) per claim. Leading with organization_id makes it O(log n + batch).
CREATE INDEX IF NOT EXISTS idx_outbox_poll_tenant
    ON outbox_jobs (organization_id, next_run_at, id)
    WHERE status = 'pending';

-- Stale-lock recovery (requeue_stale) scans only in-flight rows.
CREATE INDEX IF NOT EXISTS idx_outbox_processing_locked
    ON outbox_jobs (organization_id, locked_at)
    WHERE status = 'processing';

-- The global poll index stays: it serves operator queries ("oldest pending job anywhere").
