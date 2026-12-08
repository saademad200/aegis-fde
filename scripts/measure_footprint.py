"""Measure the numbers the free-tier budget depends on and write docs/benchmarks/footprint.json.

    uv run python scripts/measure_footprint.py \
        --admin-url postgresql://postgres:postgres@127.0.0.1:54329/postgres

1. Resident memory of the API process after startup (fresh interpreter, memory backend).
2. On-disk bytes per chunk (heap + TOAST + HNSW + GIN + btree) from N synthetic chunks,
   extrapolated to 50k chunks and to the 400 MB database budget.
3. Hybrid query latency (embed + HNSW + tsvector + RRF) through the real retriever, as the
   NOBYPASSRLS app role, p50/p95 over repeated queries.

Synthetic text only. Numbers are from whatever machine runs this; the JSON records it.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import random
import secrets
import statistics
import subprocess
import sys
import time
from pathlib import Path
from uuid import UUID, uuid4

import psycopg
from pgvector import HalfVector
from pgvector.psycopg import register_vector
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb

from aegis.adapters.fake_adapters import HashingFakeEmbedder, hashing_embedding
from aegis.adapters.postgres_store import PostgresHybridRetriever, create_pool, verify_database
from aegis.config import Settings
from aegis.domain.models import TenantId

DB_BUDGET_BYTES = 400 * 1024 * 1024
RAM_BUDGET_BYTES = 250 * 1024 * 1024
APP_LOGIN = "aegis_footprint"
VOCAB = [
    "incident",
    "outage",
    "triage",
    "escalation",
    "policy",
    "refund",
    "invoice",
    "approval",
    "vendor",
    "contract",
    "sla",
    "uptime",
    "breach",
    "disclosure",
    "retention",
    "audit",
    "export",
    "tenant",
    "region",
    "backup",
    "restore",
    "failover",
    "latency",
    "webhook",
    "signature",
    "replay",
    "token",
    "budget",
    "quota",
    "identity",
    "mfa",
    "reset",
    "certificate",
    "saml",
    "oidc",
    "provisioning",
    "payroll",
    "procurement",
    "renewal",
    "termination",
    "notice",
    "clause",
    "liability",
    "warranty",
    "support",
    "severity",
    "paging",
    "rotation",
    "runbook",
    "dashboard",
    "metric",
    "threshold",
    "alert",
]

RSS_PROBE = """
import resource, sys
from fastapi.testclient import TestClient
from aegis.config import Settings
from aegis.protocols.rest_api import create_app
with TestClient(create_app(settings=Settings(_env_file=None))) as client:
    assert client.get("/health").status_code == 200
    rss_kb = next(int(l.split()[1]) for l in open("/proc/self/status") if l.startswith("VmRSS"))
    peak_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
print(rss_kb, peak_kb)
"""


def measure_rss() -> dict[str, float]:
    out = subprocess.run(  # noqa: S603 - fixed argv, our own interpreter
        [sys.executable, "-c", RSS_PROBE], check=True, capture_output=True, text=True
    ).stdout.split()
    rss, peak = int(out[0]) * 1024, int(out[1]) * 1024
    return {
        "rss_after_startup_mb": round(rss / 2**20, 1),
        "peak_rss_mb": round(peak / 2**20, 1),
        "budget_mb": RAM_BUDGET_BYTES / 2**20,
        "headroom_mb": round((RAM_BUDGET_BYTES - peak) / 2**20, 1),
    }


def synthetic_chunk(rng: random.Random, words: int) -> str:
    return " ".join(rng.choice(VOCAB) for _ in range(words)) + f" ref{rng.randrange(10**6)}"


def build_database(root_url: str, chunks: int, words: int) -> tuple[str, str, str, str]:
    name = f"aegis_footprint_{secrets.token_hex(3)}"
    with psycopg.connect(root_url, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    admin = make_conninfo(root_url, dbname=name)
    org = uuid4()
    with psycopg.connect(admin, autocommit=True) as conn:
        for migration in sorted(Path("migrations").glob("*.sql")):
            conn.execute(migration.read_bytes())
        conn.execute(
            sql.SQL(
                "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = {r})"
                " THEN CREATE ROLE {i} LOGIN PASSWORD {p}; END IF; END $$"
            ).format(
                r=sql.Literal(APP_LOGIN), i=sql.Identifier(APP_LOGIN), p=sql.Literal(APP_LOGIN)
            )
        )
        conn.execute(sql.SQL("GRANT aegis_app TO {}").format(sql.Identifier(APP_LOGIN)))
        conn.execute(
            "INSERT INTO organizations (id, slug, webhook_secret_hash) VALUES (%s, %s, %s)",
            (org, "footprint", b"\x00" * 32),
        )
    rng = random.Random(7)  # noqa: S311 - reproducible synthetic text, not security
    with psycopg.connect(admin) as conn:
        register_vector(conn)
        doc = uuid4()
        conn.execute(
            "INSERT INTO documents (id, organization_id, external_ref, title, sha256_digest,"
            " metadata) VALUES (%s, %s, 'footprint', 'Synthetic corpus', %s, %s)",
            (doc, org, "0" * 64, Jsonb({"embedding_model": "hashing-fake-768"})),
        )
        with (
            conn.cursor() as cur,
            cur.copy(
                "COPY document_chunks (id, organization_id, document_id, chunk_index, page_number,"
                " content, token_count, embedding) FROM STDIN"
            ) as copy,
        ):
            for index in range(chunks):
                text = synthetic_chunk(rng, words)
                copy.write_row(
                    (
                        uuid4(),
                        org,
                        doc,
                        index,
                        1 + index // 10,
                        text,
                        words,
                        HalfVector(hashing_embedding(text)),
                    )
                )
        conn.commit()
    with psycopg.connect(admin, autocommit=True) as conn:
        conn.execute("VACUUM ANALYZE document_chunks")
    return name, admin, make_conninfo(admin, user=APP_LOGIN, password=APP_LOGIN), str(org)


def measure_storage(admin: str, chunks: int) -> dict[str, object]:
    with psycopg.connect(admin) as conn:
        rows = conn.execute(
            "SELECT c.relname, pg_relation_size(c.oid) FROM pg_index i"
            " JOIN pg_class c ON c.oid = i.indexrelid"
            " WHERE i.indrelid = 'document_chunks'::regclass ORDER BY 2 DESC"
        ).fetchall()
        heap = conn.execute(
            "SELECT pg_relation_size('document_chunks'),"
            " pg_total_relation_size('document_chunks') - pg_indexes_size('document_chunks')"
            " - pg_relation_size('document_chunks')"
        ).fetchone()
        total = conn.execute("SELECT pg_total_relation_size('document_chunks')").fetchone()
        database = conn.execute("SELECT pg_database_size(current_database())").fetchone()
    assert heap is not None and total is not None and database is not None
    per_chunk = total[0] / chunks
    return {
        "chunks_measured": chunks,
        "heap_bytes": heap[0],
        "toast_and_fsm_bytes": heap[1],
        "index_bytes": {name: size for name, size in rows},
        "document_chunks_total_bytes": total[0],
        "database_total_bytes": database[0],
        "bytes_per_chunk": round(per_chunk),
        "projected_50k_chunks_mb": round(per_chunk * 50_000 / 2**20, 1),
        "chunks_within_400mb_budget": int(DB_BUDGET_BYTES * 0.8 / per_chunk),
        "note": "chunks_within_400mb_budget reserves 20% for runs, outbox, ledger and bloat",
    }


async def measure_latency(app_url: str, org: str, queries: int) -> dict[str, float]:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None, storage_backend="postgres", database_url=app_url
    )
    pool = create_pool(settings)
    await pool.open(wait=True, timeout=10.0)
    try:
        retriever = PostgresHybridRetriever(
            pool, HashingFakeEmbedder(), await verify_database(pool)
        )
        rng = random.Random(11)  # noqa: S311 - reproducible synthetic queries
        tenant = TenantId(UUID(org))
        for _ in range(10):  # warm caches and the pool
            await retriever.search_rrf(tenant_id=tenant, query=synthetic_chunk(rng, 6))
        samples: list[float] = []
        for _ in range(queries):
            query = synthetic_chunk(rng, 6)
            started = time.perf_counter()
            results = await retriever.search_rrf(tenant_id=tenant, query=query)
            samples.append((time.perf_counter() - started) * 1000)
            assert results, "hybrid search returned nothing"
    finally:
        await pool.close()
    ordered = sorted(samples)
    return {
        "queries": queries,
        "p50_ms": round(statistics.median(ordered), 2),
        "p95_ms": round(ordered[int(0.95 * len(ordered)) - 1], 2),
        "max_ms": round(ordered[-1], 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--admin-url", required=True, help="superuser DSN (creates a temp DB)")
    parser.add_argument("--chunks", type=int, default=5000)
    parser.add_argument("--words", type=int, default=120, help="words per synthetic chunk")
    parser.add_argument("--queries", type=int, default=200)
    parser.add_argument("--out", type=Path, default=Path("docs/benchmarks/footprint.json"))
    args = parser.parse_args()

    report: dict[str, object] = {
        "machine": {"python": platform.python_version(), "platform": platform.platform()},
        "process": measure_rss(),
    }
    name, admin, app, org = build_database(args.admin_url, args.chunks, args.words)
    try:
        with psycopg.connect(admin) as conn:
            row = conn.execute(
                "SELECT version(), (SELECT extversion FROM pg_extension WHERE extname='vector')"
            ).fetchone()
        assert row is not None
        report["machine"] = {
            **report["machine"],
            "postgres": row[0].split(",")[0],  # type: ignore[dict-item]
            "pgvector": row[1],
        }
        report["storage"] = measure_storage(admin, args.chunks)
        report["hybrid_query_latency"] = asyncio.run(measure_latency(app, org, args.queries))
    finally:
        with psycopg.connect(args.admin_url, autocommit=True) as conn:
            conn.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
