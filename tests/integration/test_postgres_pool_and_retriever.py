"""Pool lifecycle, pgvector type registration, and the HNSW + tsvector + RRF hybrid retriever."""

from __future__ import annotations

from collections.abc import AsyncIterator
from uuid import UUID

import pytest
from pg_support import PgDatabase, SeedChunk, app_settings, seed_chunks
from pgvector import HalfVector
from psycopg.conninfo import make_conninfo

from aegis.adapters.fake_adapters import HashingFakeEmbedder, hashing_embedding
from aegis.adapters.postgres_store import (
    RRF_K,
    AppPool,
    PgCapabilities,
    PostgresHybridRetriever,
    create_pool,
    tenant_transaction,
    verify_database,
)
from aegis.domain.models import TenantId


def _chunks(*texts: str) -> list[SeedChunk]:
    return [SeedChunk(text, hashing_embedding(text)) for text in texts]


async def test_pool_connections_are_idle_typed_and_scoped(pool: AppPool) -> None:
    async with pool.connection() as conn:
        cur = await conn.execute(
            "SELECT '[1,2,3]'::halfvec AS v, current_setting('application_name') AS app,"
            " current_setting('search_path') AS sp"
        )
        row = await cur.fetchone()
    assert row is not None
    assert isinstance(row["v"], HalfVector)
    assert row["app"] == "aegis-fde"
    assert "extensions" in row["sp"]
    stats = pool.get_stats()
    assert stats.get("connections_errors", 0) == 0


async def test_retriever_fuses_dense_and_lexical_and_stays_in_tenant(
    database: PgDatabase, pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    alpha, beta = orgs
    alpha_ids = seed_chunks(
        database.admin_url,
        alpha,
        _chunks(
            "P1 incidents require acknowledgement within 15 minutes and triage within 30 minutes",
            "Refunds above 5000 dollars require CFO approval before payout",
            "Audit logs remain exportable from the admin console for 365 days",
        ),
    )
    seed_chunks(database.admin_url, beta, _chunks("P1 incidents triage within 30 minutes beta"))
    retriever = PostgresHybridRetriever(pool, HashingFakeEmbedder(), await verify_database(pool))

    results = await retriever.search_rrf(
        tenant_id=TenantId(alpha), query="P1 incidents triage within 30 minutes"
    )

    assert results, "expected at least one fused result"
    assert {r.chunk_id for r in results} <= set(alpha_ids)
    best = results[0]
    assert best.chunk_id == alpha_ids[0]
    # Top of both rankings -> 2 / (k + 1).
    assert best.rrf_score == pytest.approx(2.0 / (RRF_K + 1))
    assert all(a.rrf_score >= b.rrf_score for a, b in zip(results, results[1:], strict=False))


@pytest.fixture
async def index_only_pool(database: PgDatabase) -> AsyncIterator[AppPool]:
    """Force the HNSW path that large tables take.

    On small tables the planner prefers the btree tenant index plus an exact sort, which is
    starvation-free by construction; disabling seq scans and sorts reproduces the at-scale plan.
    """
    url = make_conninfo(database.app_url, options="-c enable_seqscan=off -c enable_sort=off")
    p = create_pool(app_settings(url))
    await p.open(wait=True, timeout=10.0)
    try:
        yield p
    finally:
        await p.close()


async def test_iterative_scan_prevents_rls_starvation_of_small_tenants(
    database: PgDatabase, index_only_pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    """A big neighbour's vectors crowd the HNSW candidate list; RLS then filters them all out.

    Without hnsw.iterative_scan the small tenant gets zero dense hits even though it owns
    rows; with it (pgvector >= 0.8) the scan continues until the tenant's rows are found.
    """
    small, big = orgs
    query = "refund approval policy for enterprise invoices"
    seed_chunks(
        database.admin_url,
        big,
        # Distinct tokens per chunk: 300 near-duplicates would leave ~60% of HNSW nodes
        # unreachable (a known graph pathology; ingest must dedupe near-identical chunks).
        _chunks(*(f"{query} region{n} batch{n % 17} owner{n % 23}" for n in range(300))),
    )
    # Topically related (one shared term each, so no full-text match) but farther from the
    # query than all 300 neighbour chunks: realistic, and well connected in the HNSW graph.
    small_ids = seed_chunks(
        database.admin_url,
        small,
        _chunks(
            "refund escalation memo for the north region",
            "approval matrix for vendor contracts",
            "policy archive retention schedule",
        ),
    )
    embedder = HashingFakeEmbedder()

    async with tenant_transaction(index_only_pool, TenantId(small)) as conn:
        cur = await conn.execute(
            "EXPLAIN SELECT id FROM document_chunks ORDER BY embedding <=> %s LIMIT 40",
            (HalfVector(hashing_embedding(query)),),
        )
        plan = "\n".join(str(row["QUERY PLAN"]) for row in await cur.fetchall())
    assert "idx_chunks_embedding_hnsw" in plan

    starved = PostgresHybridRetriever(
        index_only_pool, embedder, PgCapabilities(vector_version="0.8.1", iterative_scan=False)
    )
    assert await starved.search_rrf(tenant_id=TenantId(small), query=query) == []

    healthy = PostgresHybridRetriever(
        index_only_pool, embedder, PgCapabilities(vector_version="0.8.1", iterative_scan=True)
    )
    found = await healthy.search_rrf(tenant_id=TenantId(small), query=query)
    assert {r.chunk_id for r in found} == set(small_ids)
