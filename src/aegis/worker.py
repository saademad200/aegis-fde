"""Outbox worker (ADR-004): claim -> execute -> complete/fail, one tenant transaction at a time.

Runs as an asyncio task inside the FastAPI lifespan (Render Free has no free background
workers; ADR-001 single process). Claims commit before LLM work, so a crash mid-job leaves
the row `processing`; `requeue_stale` returns it to `pending` after the lock timeout.
"""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import asdict
from typing import Final

import structlog

from aegis.agents.compliance_refresh import ComplianceRefresher
from aegis.agents.triage_workflow import TriageWorkflow
from aegis.domain.models import ClaimedJob, TenantId, WorkflowRun
from aegis.ports.interfaces import TriageStore

log = structlog.get_logger(__name__)

STALE_LOCK_SECONDS: Final = 300
MAINTENANCE_EVERY_CYCLES: Final = 30
# How often the compliance loop looks for due watchlists (ADR-015). Which watchlists are due
# is set by `compliance_refresh_interval_s`; this only bounds how late a due one is noticed.
COMPLIANCE_REFRESH_CHECK_S: Final = 300.0


async def process_job(
    store: TriageStore, workflow: TriageWorkflow, tenant: TenantId, job: ClaimedJob
) -> None:
    run = WorkflowRun(run_id=job.run_id, tenant_id=tenant)
    try:
        outcome = await workflow.execute(run, str(job.input_payload["query"]))
    except Exception as exc:  # provider outage, rate limit, bug: retry with backoff, then dead
        log.warning(
            "triage_job_failed",
            run_id=str(job.run_id),
            attempts=job.attempts,
            error_type=type(exc).__name__,
        )
        await store.fail_job(tenant, job, f"{type(exc).__name__}: {exc}")
        return
    await store.complete_job(tenant, job, outcome)
    log.info(
        "triage_job_completed",
        run_id=str(job.run_id),
        state=outcome.state.value,
        latency_ms=outcome.latency_ms,
    )


async def run_worker_once(
    store: TriageStore, workflow: TriageWorkflow, *, batch_size: int = 5
) -> int:
    """Drain up to `batch_size` jobs per tenant (round-robin fairness). Returns jobs processed."""
    processed = 0
    for tenant in await store.list_tenant_ids():
        for job in await store.claim_jobs(tenant, batch_size=batch_size):
            await process_job(store, workflow, tenant, job)
            processed += 1
    return processed


async def run_maintenance(store: TriageStore) -> None:
    for tenant in await store.list_tenant_ids():
        await store.requeue_stale(tenant, older_than_seconds=STALE_LOCK_SECONDS)
        await store.purge_expired_idempotency_keys(tenant)


async def run_worker_forever(
    store: TriageStore,
    workflow: TriageWorkflow,
    *,
    stop: asyncio.Event,
    poll_interval_s: float = 2.0,
    batch_size: int = 5,
) -> None:
    cycle = 0
    while not stop.is_set():
        processed = 0
        try:
            if cycle % MAINTENANCE_EVERY_CYCLES == 0:
                await run_maintenance(store)
            processed = await run_worker_once(store, workflow, batch_size=batch_size)
        except Exception:  # a DB blip must never kill the loop; the next cycle retries
            log.exception("worker_cycle_failed", cycle=cycle)
        cycle += 1
        if processed == 0:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=poll_interval_s)


async def run_compliance_refresh_forever(
    refresher: ComplianceRefresher,
    *,
    stop: asyncio.Event,
    check_every_s: float = COMPLIANCE_REFRESH_CHECK_S,
) -> None:
    """Re-check due watchlists until `stop`. Its own task, so slow feeds never delay triage."""
    while not stop.is_set():
        try:
            report = await refresher.run_once()
            if report.checked:
                log.info("compliance_refresh_pass", **asdict(report))
        except Exception:  # a DB blip must never kill the loop; the next pass retries
            log.exception("compliance_refresh_pass_failed")
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=check_every_s)
