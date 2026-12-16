"""Ingest through the NOBYPASSRLS app role: tenant scoping, replace semantics, citations."""

from __future__ import annotations

import importlib.util
import os
import secrets
import sys
from pathlib import Path
from types import ModuleType
from uuid import UUID, uuid4

import psycopg
import pytest
from pg_support import PgDatabase
from psycopg import sql
from psycopg.conninfo import make_conninfo

from aegis.adapters.extractive_answerer import ExtractiveAnswerer
from aegis.adapters.fake_adapters import HashingFakeEmbedder
from aegis.adapters.postgres_store import (
    AppPool,
    PostgresDocumentStore,
    PostgresHybridRetriever,
    PostgresTriageStore,
    tenant_transaction,
    verify_database,
)
from aegis.agents.ingest import DocumentIngestor
from aegis.agents.triage_workflow import TriageWorkflow
from aegis.domain.documents import SourceDocument
from aegis.domain.models import RunState, TenantId, WorkflowRun

pytestmark = pytest.mark.integration
REPO = Path(__file__).resolve().parents[2]


def _doc(text: str, ref: str = "sla.md") -> SourceDocument:
    return SourceDocument(ref, "SLA Policy", (f"# SLA Policy\n\n{text}",), "text/markdown")


def _ingestor(pool: AppPool) -> DocumentIngestor:
    return DocumentIngestor(
        PostgresDocumentStore(pool), HashingFakeEmbedder(), embedding_model="fake:hashing-v1"
    )


async def _retriever(pool: AppPool) -> PostgresHybridRetriever:
    return PostgresHybridRetriever(pool, HashingFakeEmbedder(), await verify_database(pool))


async def test_ingested_chunks_are_retrieved_with_titles_and_stay_in_tenant(
    pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    alpha, beta = TenantId(orgs[0]), TenantId(orgs[1])
    report = await _ingestor(pool).ingest(alpha, [_doc("P1 incidents: 15 minutes.")])
    assert report.count("ingested") == 1 and report.chunks_written == 1
    retriever = await _retriever(pool)
    [hit] = await retriever.search_rrf(tenant_id=alpha, query="P1 incidents")
    assert (hit.document_title, hit.chunk_index) == ("SLA Policy", 0)
    assert await retriever.search_rrf(tenant_id=beta, query="P1 incidents") == []


async def test_replace_swaps_chunks_and_unchanged_documents_are_skipped(
    pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    alpha = TenantId(orgs[0])
    ingestor = _ingestor(pool)
    await ingestor.ingest(alpha, [_doc("First version.\n\nSecond paragraph.")])
    again = await ingestor.ingest(alpha, [_doc("First version.\n\nSecond paragraph.")])
    assert again.count("unchanged") == 1
    await ingestor.ingest(alpha, [_doc("Replaced text.")])
    async with tenant_transaction(pool, alpha) as conn:
        cur = await conn.execute("SELECT content FROM document_chunks")
        rows = [row["content"] for row in await cur.fetchall()]
        cur = await conn.execute("SELECT count(*) AS n FROM documents")
        documents = await cur.fetchone()
    assert rows == ["SLA Policy\n\nReplaced text."]
    assert documents is not None and documents["n"] == 1


async def test_app_role_deletes_are_scoped_by_rls(pool: AppPool, orgs: tuple[UUID, UUID]) -> None:
    alpha, beta = TenantId(orgs[0]), TenantId(orgs[1])
    await _ingestor(pool).ingest(alpha, [_doc("Alpha only.")])
    async with tenant_transaction(pool, beta) as conn:
        cur = await conn.execute("DELETE FROM document_chunks")
        assert cur.rowcount == 0
        cur = await conn.execute("UPDATE documents SET title = 'hijacked'")
        assert cur.rowcount == 0
    async with tenant_transaction(pool, alpha) as conn:
        cur = await conn.execute("SELECT count(*) AS n FROM document_chunks")
        row = await cur.fetchone()
    assert row is not None and row["n"] == 1


async def test_a_run_keeps_its_citation_after_the_document_is_replaced(
    pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    alpha = TenantId(orgs[0])
    ingestor = _ingestor(pool)
    await ingestor.ingest(alpha, [_doc("P1 incidents: the deadline is 15 minutes.")])
    store = PostgresTriageStore(pool)
    enqueued = await store.enqueue_triage(
        alpha,
        idempotency_key=f"cite-{uuid4().hex[:8]}",
        request_hash="h",
        input_payload={"query": "What is the P1 incidents deadline?"},
    )
    [job] = await store.claim_jobs(alpha)
    workflow = TriageWorkflow(
        await _retriever(pool), ExtractiveAnswerer(), grounding_min_confidence=0.85, model_id="x"
    )
    run = WorkflowRun(run_id=job.run_id, tenant_id=alpha)
    outcome = await workflow.execute(run, "What is the P1 incidents deadline?")
    assert outcome.state is RunState.COMPLETED
    await store.complete_job(alpha, job, outcome)

    await ingestor.ingest(alpha, [_doc("P1 incidents: the deadline is 30 minutes.")])
    view = await store.get_run(alpha, enqueued.run_id)
    assert view is not None and view.structured_output is not None
    assert view.question == "What is the P1 incidents deadline?"
    [citation] = view.structured_output["citations"]
    assert citation["document_title"] == "SLA Policy"
    assert "15 minutes" in citation["excerpt"]
    async with tenant_transaction(pool, alpha) as conn:
        cur = await conn.execute(
            "SELECT count(*) AS n FROM document_chunks WHERE id = %s", (citation["chunk_id"],)
        )
        row = await cur.fetchone()
    assert row is not None and row["n"] == 0  # the cited chunk itself is gone


def _load_quickstart() -> ModuleType:
    spec = importlib.util.spec_from_file_location("quickstart", REPO / "scripts/quickstart.py")
    assert spec is not None and spec.loader is not None
    quickstart = importlib.util.module_from_spec(spec)
    sys.modules["quickstart"] = quickstart
    spec.loader.exec_module(quickstart)
    return quickstart


async def _run_quickstart(quickstart: ModuleType, root: str, name: str) -> tuple[int, str]:
    lines: list[str] = []
    code = await quickstart.run(
        quickstart.Options(postgres=True, admin_url=root, database=name),
        quickstart.Report(write=lines.append),
    )
    return code, " ".join("\n".join(lines).split())  # the report wraps long lines


async def test_quickstart_against_postgres_passes_every_check(database: PgDatabase) -> None:
    quickstart = _load_quickstart()
    root = os.environ["AEGIS_TEST_ADMIN_DATABASE_URL"]
    name = f"aegis_quickstart_{secrets.token_hex(4)}"
    try:
        code, output = await _run_quickstart(quickstart, root, name)
    finally:
        _drop_database(root, name)
    assert code == 0, output
    assert "0 chunks (fails closed)" in output
    assert "rejected by row-level security" in output
    assert "permission denied" in output
    assert "from earlier quick starts" not in output  # a new database has no earlier runs
    _ = database  # the session database proves the server is reachable before this runs


async def test_quickstart_says_when_the_database_holds_earlier_runs(
    database: PgDatabase,
) -> None:
    quickstart = _load_quickstart()
    root = os.environ["AEGIS_TEST_ADMIN_DATABASE_URL"]
    name = f"aegis_quickstart_{secrets.token_hex(4)}"
    try:
        first_code, first = await _run_quickstart(quickstart, root, name)
        with psycopg.connect(make_conninfo(root, dbname=name)) as conn:
            row = conn.execute("SELECT count(*) FROM workflow_runs").fetchone()
        assert row is not None
        stored = int(row[0])
        second_code, second = await _run_quickstart(quickstart, root, name)
    finally:
        _drop_database(root, name)
    assert first_code == 0 and second_code == 0, second
    assert stored > 0
    assert "from earlier quick starts" not in first
    assert (
        f'Database "{name}" already holds {stored} runs from earlier quick starts, '
        "so the counts below include them. Pass --database with a new name to start clean."
    ) in second
    _ = database


def _drop_database(root: str, name: str) -> None:
    with psycopg.connect(root, autocommit=True) as conn:
        conn.execute(
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
        )
