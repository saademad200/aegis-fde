"""Ingest a folder of Markdown, text or PDF files into one tenant's Postgres corpus.

    uv run scripts/ingest.py --tenant my-company ./docs
    uv run scripts/ingest.py --org <organization uuid> ./docs/handbook.md

Connects as the app role in AEGIS_DATABASE_URL (from the environment or .env), the same
NOBYPASSRLS login the server uses, so every write is scoped to the tenant by row-level
security. Embeddings come from AEGIS_EMBEDDING_PROVIDER, which must match the server's. Run
it again after editing files: unchanged documents are skipped, changed ones are replaced.

A tenant must exist first. `--admin-url` (a superuser DSN) creates it if it is missing.
PDFs need the optional extra (`uv sync --extra pdf`) and must have a text layer.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from uuid import UUID

import httpx
import psycopg

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))  # run from a plain checkout, installed or not

from aegis.adapters.document_sources import SourceReadError, read_folder  # noqa: E402
from aegis.adapters.postgres_admin import ensure_tenant, tenant_id_for_slug  # noqa: E402
from aegis.adapters.postgres_store import PostgresDocumentStore, create_pool  # noqa: E402
from aegis.agents.ingest import DocumentIngestor, IngestReport  # noqa: E402
from aegis.bootstrap import build_embedder, embedding_model_id  # noqa: E402
from aegis.config import Settings  # noqa: E402
from aegis.domain.algorithms import TenantTokenBucket  # noqa: E402
from aegis.domain.models import TenantId  # noqa: E402


async def ingest(settings: Settings, org: UUID, path: Path) -> tuple[IngestReport, list[str]]:
    sources, skipped = read_folder(path)
    pool = create_pool(settings)
    await pool.open(wait=True, timeout=15.0)
    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            bucket = TenantTokenBucket(
                rate_per_second=settings.max_rpm / 60.0, burst_capacity=float(settings.max_rpm)
            )
            ingestor = DocumentIngestor(
                PostgresDocumentStore(pool),
                build_embedder(settings, client, bucket),
                embedding_model=embedding_model_id(settings),
            )
            report = await ingestor.ingest(TenantId(org), sources)
    finally:
        await pool.close()
    return report, [f"{item.path}: {item.reason}" for item in skipped]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    who = parser.add_mutually_exclusive_group(required=True)
    who.add_argument("--tenant", help="tenant slug (its id is derived from the slug)")
    who.add_argument("--org", type=UUID, help="organization id")
    parser.add_argument("path", type=Path, help="a folder, or a single file")
    parser.add_argument("--admin-url", help="superuser DSN; creates the tenant if missing")
    args = parser.parse_args()

    settings = Settings()
    if settings.storage_backend != "postgres":
        print(
            "AEGIS_STORAGE_BACKEND is not postgres. To try documents without a database, run:\n"
            f'  uv run scripts/quickstart.py --docs {args.path} --ask "Your question"',
            file=sys.stderr,
        )
        return 2
    org: UUID = args.org or tenant_id_for_slug(args.tenant)
    if args.admin_url:
        if args.tenant is None:
            print("--admin-url creates tenants by slug; pass --tenant", file=sys.stderr)
            return 2
        ensure_tenant(args.admin_url, args.tenant)
    try:
        report, skipped = asyncio.run(ingest(settings, org, args.path))
    except SourceReadError as exc:
        print(f"Cannot read {args.path}: {exc}", file=sys.stderr)
        return 2
    except psycopg.errors.ForeignKeyViolation:
        print(
            f"Tenant {org} does not exist. Create it with --tenant <slug> --admin-url <dsn>.",
            file=sys.stderr,
        )
        return 2

    print(f"tenant {org}")
    for doc in report.documents:
        extra = (
            f", {doc.duplicates_dropped} duplicate chunks dropped" if doc.duplicates_dropped else ""
        )
        detail = f" ({doc.chunks} chunks{extra})" if doc.status == "ingested" else ""
        print(f"  {doc.status:<9} {doc.external_ref}{detail}")
    for mark in report.flagged:
        print(
            f"  flagged   {mark.external_ref} chunk {mark.chunk_index}: {', '.join(mark.markers)}"
        )
    for line in skipped:
        print(f"  skipped   {line}")
    print(
        f"{report.count('ingested')} ingested, {report.count('unchanged')} unchanged, "
        f"{report.chunks_written} chunks written, embeddings: {embedding_model_id(settings)}"
    )
    if report.flagged:
        print(
            "Flagged chunks are stored, and retrieval quarantines them: they never reach a model."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
