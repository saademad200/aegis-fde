"""PostgreSQL adapters: async pool, tenant transactions, hybrid RAG, outbox, idempotency, ledger.

Invariants (ADR-002, ADR-004, CONTRIBUTING.md):
* Every tenant-data statement runs inside `tenant_transaction`, whose first statement is
  `SELECT set_config('app.current_org_id', %s, true)`. FORCE ROW LEVEL SECURITY does the rest.
  Documented exceptions, which touch no tenant rows: `list_tenant_ids` (reads the tenant
  registry) and `verify_database` (reads catalogs at startup).
* No transaction is ever held open across a network call (LLM or embedding provider).
* All values are bound parameters; the only dynamic SQL is the semantic compiler's output,
  whose identifiers are regex-validated by Pydantic when the YAML catalog is parsed.
"""

from __future__ import annotations

import hmac
import math
import secrets
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Final, TypeAlias
from uuid import UUID, uuid4

import psycopg
from pgvector import HalfVector
from pgvector.psycopg import register_vector_async
from psycopg import AsyncConnection
from psycopg.rows import DictRow, dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool

from aegis.config import Settings
from aegis.domain.algorithms import reciprocal_rank_fusion
from aegis.domain.documents import DocumentFingerprint, DocumentRecord, EmbeddedChunk
from aegis.domain.errors import (
    EmbeddingDimensionError,
    IdempotencyConflictError,
    InsecureDatabaseRoleError,
)
from aegis.domain.models import (
    EMBEDDING_DIM,
    ClaimedJob,
    EnqueueResult,
    LedgerEvent,
    RetrievedChunk,
    RunOutcome,
    RunState,
    RunView,
    TenantId,
    WebhookKeyState,
)
from aegis.ports.interfaces import EmbeddingProvider
from aegis.semantic.compiler import CompiledMetricQuery

AppConnection: TypeAlias = AsyncConnection[DictRow]
AppPool: TypeAlias = AsyncConnectionPool[AppConnection]

RRF_K: Final = 60
MAX_JOB_ATTEMPTS: Final = 5
MAX_BACKOFF_SECONDS: Final = 300.0
IDEMPOTENCY_TTL: Final = "24 hours"
FLOAT16_MAX: Final = 65504.0
_RNG: Final = secrets.SystemRandom()


# --------------------------------------------------------------------------- pool lifecycle


async def configure_connection(conn: AppConnection) -> None:
    """Per-connection setup run once by the pool when it opens a new server connection."""
    await conn.execute(
        "SET search_path = public, extensions"
    )  # Supabase puts pgvector in `extensions`
    await register_vector_async(conn)
    # TypeInfo.fetch opened a transaction; the pool discards connections left non-IDLE.
    await conn.commit()


def create_pool(settings: Settings) -> AppPool:
    """Create (but do not open) the shared pool; the FastAPI lifespan opens and closes it."""
    return AsyncConnectionPool(
        settings.database_url.get_secret_value(),
        connection_class=AsyncConnection[DictRow],
        kwargs={
            "row_factory": dict_row,
            # Safe behind PgBouncer/Supavisor transaction pooling (Neon pooled endpoints).
            "prepare_threshold": None,
            "application_name": "aegis-fde",
        },
        min_size=settings.db_pool_min_size,
        max_size=settings.db_pool_max_size,
        open=False,
        configure=configure_connection,
        check=AsyncConnectionPool.check_connection,  # free tiers drop idle connections
        name="aegis",
    )


@asynccontextmanager
async def tenant_transaction(pool: AppPool, tenant: TenantId) -> AsyncIterator[AppConnection]:
    """Yield a connection inside a transaction scoped to exactly one tenant by RLS."""
    async with pool.connection() as conn, conn.transaction():
        await conn.execute(
            "SELECT set_config('app.current_org_id', %s, true)", (str(tenant.value),)
        )
        yield conn


@dataclass(frozen=True, slots=True)
class PgCapabilities:
    vector_version: str
    iterative_scan: bool


def _version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split(".") if part.isdigit())


async def verify_database(pool: AppPool) -> PgCapabilities:
    """Refuse to run as a role that bypasses RLS; detect pgvector features."""
    async with pool.connection() as conn:
        cur = await conn.execute(
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
        )
        role = await cur.fetchone()
        if role is None or role["rolsuper"] or role["rolbypassrls"]:
            raise InsecureDatabaseRoleError(
                "Database role bypasses Row Level Security (superuser or BYPASSRLS); "
                "connect as a member of the NOBYPASSRLS `aegis_app` role"
            )
        cur = await conn.execute("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
        ext = await cur.fetchone()
    if ext is None:
        raise InsecureDatabaseRoleError("pgvector extension is not installed")
    version = str(ext["extversion"])
    return PgCapabilities(
        vector_version=version, iterative_scan=_version_tuple(version) >= (0, 8, 0)
    )


# --------------------------------------------------------------------------- hybrid retrieval


def to_halfvec(values: Sequence[float]) -> HalfVector:
    """Parse an embedding at the boundary: exact dimension, finite, float16-representable."""
    if len(values) != EMBEDDING_DIM:
        raise EmbeddingDimensionError(
            f"Expected {EMBEDDING_DIM}-dimensional embedding, got {len(values)}"
        )
    floats = [float(v) for v in values]
    if any(not math.isfinite(v) or abs(v) > FLOAT16_MAX for v in floats):
        raise EmbeddingDimensionError(
            "Embedding contains non-finite or out-of-float16-range values"
        )
    return HalfVector(floats)


_HYBRID_SQL: Final = """
WITH dense_raw AS MATERIALIZED (
    -- HNSW walk; RLS filters candidates. relaxed_order may emit slightly out-of-order rows,
    -- so distances are materialized and re-ranked below (pgvector iterative-scan guidance).
    SELECT id, embedding <=> %(emb)s AS distance
    FROM document_chunks
    ORDER BY embedding <=> %(emb)s
    LIMIT %(n)s
), dense AS (
    SELECT id, row_number() OVER (ORDER BY distance, id) AS rnk FROM dense_raw
), lexical AS (
    SELECT c.id, row_number() OVER (ORDER BY ts_rank_cd(c.content_tsv, q) DESC, c.id) AS rnk
    FROM document_chunks c, websearch_to_tsquery('english', %(q)s) AS q
    WHERE c.content_tsv @@ q
    ORDER BY ts_rank_cd(c.content_tsv, q) DESC, c.id
    LIMIT %(n)s
), ids AS (
    SELECT id FROM dense UNION SELECT id FROM lexical
)
SELECT c.id, c.document_id, c.content, c.token_count, c.page_number, c.chunk_index,
       doc.title AS document_title, d.rnk AS dense_rank, l.rnk AS lexical_rank
FROM ids
JOIN document_chunks c ON c.id = ids.id
JOIN documents doc ON doc.id = c.document_id
LEFT JOIN dense d ON d.id = c.id
LEFT JOIN lexical l ON l.id = c.id
"""


class PostgresHybridRetriever:
    """HNSW (halfvec cosine) + GIN tsvector candidates, fused in Python by RRF k=60."""

    def __init__(
        self,
        pool: AppPool,
        embedder: EmbeddingProvider,
        caps: PgCapabilities,
        *,
        candidates: int = 40,
        ef_search: int = 100,
    ) -> None:
        self._pool = pool
        self._embedder = embedder
        self._caps = caps
        self._candidates = candidates
        self._ef_search = ef_search

    async def search_rrf(
        self,
        *,
        tenant_id: TenantId,
        query: str,
        top_k: int = 12,
    ) -> Sequence[RetrievedChunk]:
        embedding = to_halfvec(await self._embedder.embed_query(query))  # network call: no tx open
        async with tenant_transaction(self._pool, tenant_id) as conn:
            if self._caps.iterative_scan:
                # RLS filters HNSW candidates *after* the graph walk; keep scanning until the
                # tenant's LIMIT is satisfied instead of starving small tenants (pgvector >= 0.8).
                await conn.execute(
                    "SELECT set_config('hnsw.iterative_scan', 'relaxed_order', true),"
                    " set_config('hnsw.ef_search', %s, true)",
                    (str(self._ef_search),),
                )
            cur = await conn.execute(
                _HYBRID_SQL, {"emb": embedding, "q": query, "n": self._candidates}
            )
            rows = await cur.fetchall()

        dense = [r["id"] for r in sorted(rows, key=_rank_key("dense_rank")) if r["dense_rank"]]
        lexical = [
            r["id"] for r in sorted(rows, key=_rank_key("lexical_rank")) if r["lexical_rank"]
        ]
        by_id = {r["id"]: r for r in rows}
        return [
            RetrievedChunk(
                chunk_id=chunk_id,
                document_id=by_id[chunk_id]["document_id"],
                content=by_id[chunk_id]["content"],
                token_count=by_id[chunk_id]["token_count"],
                page_number=by_id[chunk_id]["page_number"],
                rrf_score=score,
                document_title=by_id[chunk_id]["document_title"],
                chunk_index=by_id[chunk_id]["chunk_index"],
            )
            for chunk_id, score in reciprocal_rank_fusion(dense, lexical, k=RRF_K, top_n=top_k)
        ]


def _rank_key(column: str) -> Any:
    def key(row: DictRow) -> int:
        rank = row[column]
        return int(rank) if rank is not None else 1 << 30

    return key


# --------------------------------------------------------------------------- documents


class PostgresDocumentStore:
    """Documents and chunks, written through the NOBYPASSRLS app role in tenant transactions.

    `replace_document` upserts the document row and swaps its chunks in one transaction, so a
    reader sees the old chunks or the new ones, never a mix. Chunk ids change on replace; runs
    keep their own copy of what they cited (`CitedSource`), so old answers stay explainable.
    Needs migration 007 (UPDATE on document metadata, DELETE on chunks for the app role).
    """

    def __init__(self, pool: AppPool) -> None:
        self._pool = pool

    async def stored_fingerprint(
        self, tenant: TenantId, external_ref: str
    ) -> DocumentFingerprint | None:
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(
                "SELECT sha256_digest, metadata->>'embedding_model' AS embedding_model"
                " FROM documents WHERE external_ref = %s",
                (external_ref,),
            )
            row = await cur.fetchone()
        if row is None:
            return None
        return DocumentFingerprint(row["sha256_digest"], row["embedding_model"] or "")

    async def replace_document(
        self, tenant: TenantId, document: DocumentRecord, chunks: Sequence[EmbeddedChunk]
    ) -> UUID:
        vectors = [to_halfvec(item.embedding) for item in chunks]  # parse before opening a tx
        metadata = {**document.metadata, "embedding_model": document.embedding_model}
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(
                "INSERT INTO documents (organization_id, external_ref, title, sha256_digest,"
                " metadata) VALUES (%s, %s, %s, %s, %s)"
                " ON CONFLICT (organization_id, external_ref) DO UPDATE SET"
                " title = EXCLUDED.title, sha256_digest = EXCLUDED.sha256_digest,"
                " metadata = EXCLUDED.metadata"
                " RETURNING id",
                (
                    tenant.value,
                    document.external_ref,
                    document.title,
                    document.sha256,
                    Jsonb(metadata),
                ),
            )
            row = await cur.fetchone()
            if row is None:  # pragma: no cover - RETURNING always yields the upserted row
                raise RuntimeError("document upsert returned no row")
            document_id: UUID = row["id"]
            await conn.execute("DELETE FROM document_chunks WHERE document_id = %s", (document_id,))
            async with conn.cursor() as cursor:
                await cursor.executemany(
                    "INSERT INTO document_chunks (organization_id, document_id, chunk_index,"
                    " page_number, content, token_count, embedding)"
                    " VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    [
                        (
                            tenant.value,
                            document_id,
                            item.chunk.index,
                            item.chunk.page_number,
                            item.chunk.content,
                            item.chunk.token_count,
                            vector,
                        )
                        for item, vector in zip(chunks, vectors, strict=True)
                    ],
                )
        return document_id


# --------------------------------------------------------------------------- tenant keys


class PostgresTenantKeyRegistry:
    """Reads webhook key versions from the tenant registry (ADR-011).

    Documented RLS exception, like `list_tenant_ids`: `organizations` is the tenant registry
    and holds no tenant data or secrets, and authentication must resolve the tenant before a
    tenant transaction can exist. The app role can SELECT it but cannot rotate keys.
    """

    def __init__(self, pool: AppPool) -> None:
        self._pool = pool

    async def get_webhook_keys(self, organization_id: UUID) -> WebhookKeyState | None:
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT webhook_key_version, webhook_prev_key_version,"
                " webhook_prev_key_expires_at FROM organizations WHERE id = %s",
                (organization_id,),
            )
            row = await cur.fetchone()
        if row is None:
            return None
        return WebhookKeyState(
            organization_id=organization_id,
            current_version=row["webhook_key_version"],
            previous_version=row["webhook_prev_key_version"],
            previous_expires_at=row["webhook_prev_key_expires_at"],
        )


# --------------------------------------------------------------------------- triage store


class PostgresTriageStore:
    """Durable intake (transactional outbox), idempotency keys, append-only ledger, metrics."""

    def __init__(self, pool: AppPool) -> None:
        self._pool = pool

    async def enqueue_triage(
        self,
        tenant: TenantId,
        *,
        idempotency_key: str,
        request_hash: str,
        input_payload: Mapping[str, Any],
    ) -> EnqueueResult:
        run_id = uuid4()
        body = {"run_id": str(run_id), "state": RunState.RECEIVED.value}
        try:
            async with tenant_transaction(self._pool, tenant) as conn:
                cur = await conn.execute(
                    "INSERT INTO idempotency_keys (organization_id, key, request_hash,"
                    " response_status, response_body, expires_at)"
                    " VALUES (%s, %s, %s, 202, %s, now() + %s::interval)"
                    " ON CONFLICT (organization_id, key) DO NOTHING RETURNING key",
                    (tenant.value, idempotency_key, request_hash, Jsonb(body), IDEMPOTENCY_TTL),
                )
                if await cur.fetchone() is None:
                    return await _replay(conn, idempotency_key, request_hash)
                await conn.execute(
                    "INSERT INTO workflow_runs (id, organization_id, idempotency_key, state,"
                    " input_payload) VALUES (%s, %s, %s, %s, %s)",
                    (
                        run_id,
                        tenant.value,
                        idempotency_key,
                        RunState.RECEIVED.value,
                        Jsonb(dict(input_payload)),
                    ),
                )
                await conn.execute(
                    "INSERT INTO outbox_jobs (organization_id, workflow_run_id) VALUES (%s, %s)",
                    (tenant.value, run_id),
                )
        except psycopg.errors.UniqueViolation as exc:
            # workflow_runs keeps keys forever; the response cache in idempotency_keys expires.
            raise IdempotencyConflictError(
                "Idempotency key was already used and its stored response has expired"
            ) from exc
        return EnqueueResult(run_id=run_id, replayed=False, status_code=202, body=body)

    async def list_tenant_ids(self) -> Sequence[TenantId]:
        # Documented exception: `organizations` is the tenant registry (no tenant column, no RLS).
        async with self._pool.connection() as conn:
            cur = await conn.execute("SELECT id FROM organizations ORDER BY id")
            return [TenantId(row["id"]) for row in await cur.fetchall()]

    async def claim_jobs(self, tenant: TenantId, *, batch_size: int = 5) -> Sequence[ClaimedJob]:
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(
                """
                WITH c AS (
                    SELECT id FROM outbox_jobs
                    WHERE status = 'pending' AND next_run_at <= now()
                    ORDER BY next_run_at, id
                    LIMIT %(n)s
                    FOR UPDATE SKIP LOCKED
                ), u AS (
                    UPDATE outbox_jobs o
                    SET status = 'processing', locked_at = now(), attempts = o.attempts + 1
                    FROM c WHERE o.id = c.id
                    RETURNING o.id, o.workflow_run_id, o.attempts
                )
                SELECT u.id AS job_id, u.workflow_run_id AS run_id, u.attempts, r.input_payload
                FROM u JOIN workflow_runs r ON r.id = u.workflow_run_id
                ORDER BY u.id
                """,
                {"n": batch_size},
            )
            rows = await cur.fetchall()
        # The claim commits before any LLM work: no lock or transaction spans the network call.
        return [
            ClaimedJob(
                job_id=r["job_id"],
                run_id=r["run_id"],
                attempts=r["attempts"],
                input_payload=r["input_payload"],
            )
            for r in rows
        ]

    async def complete_job(self, tenant: TenantId, job: ClaimedJob, outcome: RunOutcome) -> None:
        confidence = round(outcome.confidence, 3) if outcome.confidence is not None else None
        async with tenant_transaction(self._pool, tenant) as conn:
            await conn.execute(
                "UPDATE workflow_runs SET state = %s, step_count = %s, structured_output = %s,"
                " confidence_score = %s, total_tokens = %s, latency_ms = %s, updated_at = now()"
                " WHERE id = %s",
                (
                    outcome.state.value,
                    outcome.step_count,
                    Jsonb(outcome.structured_output()),
                    confidence,
                    outcome.total_tokens,
                    outcome.latency_ms,
                    job.run_id,
                ),
            )
            for event in outcome.ledger_events:
                await _insert_ledger(conn, tenant, job.run_id, event)
            await conn.execute(
                "UPDATE outbox_jobs SET status = 'done', locked_at = NULL, last_error = NULL"
                " WHERE id = %s",
                (job.job_id,),
            )

    async def append_ledger_event(self, tenant: TenantId, run_id: UUID, event: LedgerEvent) -> None:
        async with tenant_transaction(self._pool, tenant) as conn:
            await _insert_ledger(conn, tenant, run_id, event)

    async def fail_job(self, tenant: TenantId, job: ClaimedJob, error: str) -> None:
        message = error[:500]
        async with tenant_transaction(self._pool, tenant) as conn:
            if job.attempts >= MAX_JOB_ATTEMPTS:
                await conn.execute(
                    "UPDATE outbox_jobs SET status = 'dead', locked_at = NULL, last_error = %s"
                    " WHERE id = %s",
                    (message, job.job_id),
                )
                await conn.execute(
                    "UPDATE workflow_runs SET state = %s, updated_at = now() WHERE id = %s",
                    (RunState.FAILED.value, job.run_id),
                )
                return
            # Exponential backoff with full jitter (AWS architecture blog): U(0, min(cap, 2^n)).
            delay = _RNG.uniform(0.0, min(MAX_BACKOFF_SECONDS, 2.0**job.attempts))
            await conn.execute(
                "UPDATE outbox_jobs SET status = 'pending', locked_at = NULL, last_error = %s,"
                " next_run_at = now() + make_interval(secs => %s) WHERE id = %s",
                (message, delay, job.job_id),
            )

    async def requeue_stale(self, tenant: TenantId, *, older_than_seconds: int = 300) -> int:
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(
                "UPDATE outbox_jobs SET status = 'pending', locked_at = NULL, next_run_at = now()"
                " WHERE status = 'processing'"
                " AND locked_at < now() - make_interval(secs => %s)",
                (older_than_seconds,),
            )
            return cur.rowcount

    async def purge_expired_idempotency_keys(self, tenant: TenantId) -> int:
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute("DELETE FROM idempotency_keys WHERE expires_at < now()")
            return cur.rowcount

    async def get_run(self, tenant: TenantId, run_id: UUID) -> RunView | None:
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(_RUN_VIEW_SQL + " WHERE id = %s", (run_id,))
            row = await cur.fetchone()
        return _run_view(row) if row is not None else None

    async def list_recent_runs(self, tenant: TenantId, *, limit: int = 25) -> Sequence[RunView]:
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(
                _RUN_VIEW_SQL + " ORDER BY created_at DESC, id LIMIT %s", (limit,)
            )
            return [_run_view(row) for row in await cur.fetchall()]

    async def run_metric(self, tenant: TenantId, compiled: CompiledMetricQuery) -> float:
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(compiled.sql, compiled.params)
            row = await cur.fetchone()
        value = row["value"] if row is not None else 0
        return float(value) if isinstance(value, (int, float, Decimal)) else 0.0


_RUN_VIEW_SQL: Final = (
    "SELECT id, state, confidence_score, latency_ms, total_tokens, structured_output, created_at,"
    " input_payload->>'query' AS question"
    " FROM workflow_runs"
)


def _run_view(row: DictRow) -> RunView:
    confidence = row["confidence_score"]
    return RunView(
        run_id=row["id"],
        state=RunState(row["state"]),
        confidence_score=float(confidence) if confidence is not None else None,
        latency_ms=row["latency_ms"],
        total_tokens=row["total_tokens"],
        structured_output=row["structured_output"],
        created_at=row["created_at"],
        question=row["question"],
    )


async def _replay(conn: AppConnection, key: str, request_hash: str) -> EnqueueResult:
    cur = await conn.execute(
        "SELECT request_hash, response_status, response_body FROM idempotency_keys WHERE key = %s",
        (key,),
    )
    row = await cur.fetchone()
    if row is None:  # pragma: no cover - the conflicting row is visible under READ COMMITTED
        raise IdempotencyConflictError("Idempotency key conflict could not be resolved")
    if not hmac.compare_digest(str(row["request_hash"]), request_hash):
        raise IdempotencyConflictError("Idempotency key was reused with a different request body")
    stored: dict[str, Any] = row["response_body"]
    return EnqueueResult(
        run_id=UUID(str(stored["run_id"])),
        replayed=True,
        status_code=int(row["response_status"]),
        body=stored,
    )


async def _insert_ledger(
    conn: AppConnection, tenant: TenantId, run_id: UUID, event: LedgerEvent
) -> None:
    await conn.execute(
        "INSERT INTO audit_eval_ledger (organization_id, workflow_run_id, event_type, model_id,"
        " prompt_version, citation_grounding_score, injection_flags, payload_snapshot)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        (
            tenant.value,
            run_id,
            event.event_type,
            event.model_id,
            event.prompt_version,
            round(event.citation_grounding_score, 3)
            if event.citation_grounding_score is not None
            else None,
            Jsonb(list(event.injection_flags)),
            Jsonb(dict(event.payload_snapshot)),
        ),
    )
