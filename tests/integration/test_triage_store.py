"""Transactional outbox, idempotency, ledger, KPI parity and the worker, against real Postgres."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import psycopg
import pytest
from pg_support import PgDatabase, SeedChunk, seed_chunks

from aegis.adapters.fake_adapters import (
    DeterministicFakeLLM,
    HashingFakeEmbedder,
    InMemoryTriageStore,
    hashing_embedding,
)
from aegis.adapters.postgres_store import (
    MAX_JOB_ATTEMPTS,
    AppPool,
    PostgresHybridRetriever,
    PostgresTriageStore,
    verify_database,
)
from aegis.agents.triage_workflow import TriageWorkflow, grounding_threshold_from_catalog
from aegis.domain.errors import IdempotencyConflictError
from aegis.domain.models import ClaimedJob, RunState, RunView, TenantId
from aegis.semantic.compiler import compile_metric_sql
from aegis.semantic.registry import MetricRole, load_semantic_catalog
from aegis.worker import run_worker_once

CATALOG = load_semantic_catalog(Path("config/semantic/metrics.yaml"))


async def _enqueue(store: PostgresTriageStore, org: UUID, key: str, digest: str = "h1") -> UUID:
    result = await store.enqueue_triage(
        TenantId(org), idempotency_key=key, request_hash=digest, input_payload={"query": "P1 SLA?"}
    )
    return result.run_id


def _admin_one(database: PgDatabase, query: str, params: tuple[object, ...]) -> tuple:  # type: ignore[type-arg]
    with psycopg.connect(database.admin_url, autocommit=True) as conn:
        row = conn.execute(query, params).fetchone()
    assert row is not None
    return row


async def test_enqueue_is_atomic_and_replay_is_idempotent(
    database: PgDatabase, pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    store = PostgresTriageStore(pool)
    alpha = orgs[0]
    first = await store.enqueue_triage(
        TenantId(alpha),
        idempotency_key="key-00001",
        request_hash="h1",
        input_payload={"query": "q"},
    )
    replay = await store.enqueue_triage(
        TenantId(alpha),
        idempotency_key="key-00001",
        request_hash="h1",
        input_payload={"query": "q"},
    )
    assert (first.replayed, replay.replayed) == (False, True)
    assert replay.run_id == first.run_id and replay.status_code == 202
    counts = _admin_one(
        database,
        "SELECT (SELECT count(*) FROM workflow_runs WHERE organization_id = %s),"
        " (SELECT count(*) FROM outbox_jobs WHERE organization_id = %s)",
        (alpha, alpha),
    )
    assert counts == (1, 1)
    with pytest.raises(IdempotencyConflictError, match="different request body"):
        await store.enqueue_triage(
            TenantId(alpha), idempotency_key="key-00001", request_hash="h2", input_payload={}
        )


async def test_same_key_in_two_tenants_is_independent(
    pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    store = PostgresTriageStore(pool)
    a = await _enqueue(store, orgs[0], "shared-key-1")
    b = await _enqueue(store, orgs[1], "shared-key-1")
    assert a != b


async def test_expired_and_purged_key_cannot_create_a_second_run(
    database: PgDatabase, pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    store = PostgresTriageStore(pool)
    alpha = TenantId(orgs[0])
    await _enqueue(store, orgs[0], "expiring-key")
    with psycopg.connect(database.admin_url, autocommit=True) as conn:
        conn.execute(
            "UPDATE idempotency_keys SET expires_at = now() - interval '1 minute'"
            " WHERE organization_id = %s",
            (orgs[0],),
        )
    assert await store.purge_expired_idempotency_keys(alpha) == 1
    with pytest.raises(IdempotencyConflictError, match="expired"):
        await _enqueue(store, orgs[0], "expiring-key")


async def test_claim_skips_rows_locked_by_another_worker(
    database: PgDatabase, pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    store = PostgresTriageStore(pool)
    alpha = orgs[0]
    run_ids = [await _enqueue(store, alpha, f"lock-key-{n}") for n in range(3)]
    with psycopg.connect(database.admin_url) as other_worker:  # holds a row lock, uncommitted
        other_worker.execute(
            "SELECT id FROM outbox_jobs WHERE workflow_run_id = %s FOR UPDATE", (run_ids[0],)
        )
        claimed = await store.claim_jobs(TenantId(alpha), batch_size=10)
        other_worker.rollback()
    assert {job.run_id for job in claimed} == set(run_ids[1:])
    assert all(job.attempts == 1 for job in claimed)
    assert await store.claim_jobs(TenantId(alpha)) != []  # the released row is claimable now


async def test_claims_never_cross_tenants(pool: AppPool, orgs: tuple[UUID, UUID]) -> None:
    store = PostgresTriageStore(pool)
    await _enqueue(store, orgs[0], "alpha-only-1")
    assert await store.claim_jobs(TenantId(orgs[1])) == []
    assert len(await store.claim_jobs(TenantId(orgs[0]))) == 1


async def test_fail_job_backs_off_then_dead_letters(
    database: PgDatabase, pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    store = PostgresTriageStore(pool)
    alpha = TenantId(orgs[0])
    run_id = await _enqueue(store, orgs[0], "flaky-key-1")
    (job,) = await store.claim_jobs(alpha)
    await store.fail_job(alpha, job, "ProviderTransientError: HTTP 503")
    status, error, delayed = _admin_one(
        database,
        "SELECT status, last_error, next_run_at >= now() - interval '1 second'"
        " FROM outbox_jobs WHERE id = %s",
        (job.job_id,),
    )
    assert (status, error, delayed) == ("pending", "ProviderTransientError: HTTP 503", True)

    last = ClaimedJob(job.job_id, run_id, MAX_JOB_ATTEMPTS, job.input_payload)
    await store.fail_job(alpha, last, "still failing")
    status, state = _admin_one(
        database,
        "SELECT o.status, r.state FROM outbox_jobs o JOIN workflow_runs r"
        " ON r.id = o.workflow_run_id WHERE o.id = %s",
        (job.job_id,),
    )
    assert (status, state) == ("dead", "FAILED")


async def test_requeue_stale_recovers_crashed_claims(
    database: PgDatabase, pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    store = PostgresTriageStore(pool)
    alpha = TenantId(orgs[0])
    await _enqueue(store, orgs[0], "crash-key-1")
    (job,) = await store.claim_jobs(alpha)
    assert await store.requeue_stale(alpha, older_than_seconds=300) == 0
    with psycopg.connect(database.admin_url, autocommit=True) as conn:
        conn.execute(
            "UPDATE outbox_jobs SET locked_at = now() - interval '10 minutes' WHERE id = %s",
            (job.job_id,),
        )
    assert await store.requeue_stale(alpha, older_than_seconds=300) == 1
    (again,) = await store.claim_jobs(alpha)
    assert again.job_id == job.job_id and again.attempts == 2


async def test_worker_end_to_end_completes_grounded_run_and_writes_ledger(
    database: PgDatabase, pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    alpha = orgs[0]
    text = "Enterprise SLA Policy 4.2: P1 incidents require triage within 30 minutes."
    (chunk_id,) = seed_chunks(database.admin_url, alpha, [SeedChunk(text, hashing_embedding(text))])
    store = PostgresTriageStore(pool)
    retriever = PostgresHybridRetriever(pool, HashingFakeEmbedder(), await verify_database(pool))
    workflow = TriageWorkflow(
        retriever,
        DeterministicFakeLLM(),
        grounding_min_confidence=grounding_threshold_from_catalog(CATALOG),
        model_id="deterministic-fake",
    )
    run_id = await _enqueue(store, alpha, "e2e-key-0001")

    assert await run_worker_once(store, workflow) >= 1

    view = await store.get_run(TenantId(alpha), run_id)
    assert view is not None and view.state is RunState.COMPLETED
    assert view.structured_output is not None
    assert view.structured_output["cited_chunk_ids"] == [str(chunk_id)]
    assert await store.get_run(TenantId(orgs[1]), run_id) is None
    event_type, grounding, outbox = _admin_one(
        database,
        "SELECT l.event_type, l.citation_grounding_score, o.status FROM audit_eval_ledger l"
        " JOIN outbox_jobs o ON o.workflow_run_id = l.workflow_run_id"
        " WHERE l.workflow_run_id = %s",
        (run_id,),
    )
    assert (event_type, float(grounding), outbox) == ("evaluated", 1.0, "done")


RUN_FIXTURE: list[tuple[RunState, float | None, int]] = [
    (RunState.COMPLETED, 0.95, 400),
    (RunState.COMPLETED, 0.91, 600),
    (RunState.COMPLETED, 0.84, 800),  # completed but below the 0.85 grounding bar
    (RunState.ESCALATED, 0.40, 300),
    (RunState.ESCALATED, None, 100),
    (RunState.FAILED, None, 50),
    (RunState.RECEIVED, None, 0),
]


async def test_golden_kpis_match_between_postgres_and_memory(
    database: PgDatabase, pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    """The governed SQL and the in-memory evaluator must agree on the same fixture."""
    alpha = orgs[0]
    memory = InMemoryTriageStore(CATALOG)
    with psycopg.connect(database.admin_url, autocommit=True) as conn:
        for index, (state, confidence, latency) in enumerate(RUN_FIXTURE):
            run_id = uuid4()
            conn.execute(
                "INSERT INTO workflow_runs (id, organization_id, idempotency_key, state,"
                " confidence_score, latency_ms, input_payload) VALUES (%s,%s,%s,%s,%s,%s,'{}')",
                (run_id, alpha, f"kpi-{index}", state.value, confidence, latency),
            )
            memory.seed_view(
                TenantId(alpha),
                RunView(run_id, state, confidence, latency, 0, None, datetime.now(UTC)),
            )
    postgres = PostgresTriageStore(pool)
    expected = {
        "total_runs": 5.0,
        "grounded_completed_runs": 2.0,
        "escalated_runs": 2.0,
        "avg_latency_ms": 600.0,
        "grounded_completion_rate": 0.4,
        "escalation_rate": 0.4,
    }
    for metric, value in expected.items():
        compiled = compile_metric_sql(CATALOG, metric, MetricRole.ANALYST)
        assert await postgres.run_metric(TenantId(alpha), compiled) == pytest.approx(value), metric
        assert await memory.run_metric(TenantId(alpha), compiled) == pytest.approx(value), metric
