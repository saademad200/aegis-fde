"""Prepare a Postgres database for a local demo: migrations, login role, tenant, policy chunks.

    uv run python scripts/seed_demo.py \
        --admin-url postgresql://postgres:postgres@127.0.0.1:54329/postgres

Idempotent: re-running applies only new migrations and skips existing rows. Chunks are
inserted through the NOBYPASSRLS app role inside a tenant transaction, the same path the
service uses. Synthetic policy text only.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import secrets
from pathlib import Path
from uuid import UUID, uuid5

import httpx
import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.types.json import Jsonb
from pydantic import SecretStr

from aegis.adapters.postgres_store import create_pool, tenant_transaction, to_halfvec
from aegis.bootstrap import build_embedder
from aegis.config import Settings
from aegis.domain.algorithms import TenantTokenBucket
from aegis.domain.models import TenantId
from aegis.security.webhook_keys import derive_webhook_secret

NAMESPACE = UUID("2b8f6a64-5d0e-4d6c-9d55-0c7b8e1f4a21")
POLICIES: dict[str, list[str]] = {
    "Enterprise SLA Policy": [
        "Section 4.2: P1 incidents require acknowledgement within 15 minutes and triage "
        "within 30 minutes, 24x7.",
        "Section 4.3: P2 incidents require acknowledgement within 1 hour during business hours.",
        "Section 1.1: The Enterprise plan uptime commitment is 99.95% per calendar month.",
    ],
    "Finance Policy": [
        "Section 5.2: Refunds above $5,000 require CFO approval before payout.",
        "Section 3.4: Duplicate charges are refunded to the original payment method within "
        "5 business days after finance approval.",
    ],
    "Security Policy": [
        "Section 9.1: Confirmed breaches affecting customer data are disclosed to affected "
        "customers within 72 hours.",
        "Identity Runbook 4: Lost MFA devices require identity re-verification approved by "
        "two administrators before reset.",
    ],
    "Error Catalog": [
        "ERR-4021: the webhook signature timestamp is outside the 300-second replay window.",
        "ERR-4290: the public API rate limit of 600 requests per minute per token was exceeded.",
    ],
}


def apply_migrations(admin_url: str) -> list[str]:
    applied: list[str] = []
    with psycopg.connect(admin_url, autocommit=True) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            " version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())"
        )
        done = {row[0] for row in conn.execute("SELECT version FROM schema_migrations")}
        for path in sorted(Path("migrations").glob("*.sql")):
            if path.name in done:
                continue
            with conn.transaction():
                conn.execute(path.read_bytes())
                conn.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (path.name,))
            applied.append(path.name)
    return applied


def ensure_database(root_url: str, name: str) -> str:
    with psycopg.connect(root_url, autocommit=True) as conn:
        exists = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone()
        if exists is None:
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    return make_conninfo(root_url, dbname=name)


def ensure_login(admin_url: str, login: str, password: str) -> None:
    with psycopg.connect(admin_url, autocommit=True) as conn:
        exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (login,)).fetchone()
        verb = "ALTER" if exists else "CREATE"
        conn.execute(
            sql.SQL(verb + " ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD {}").format(
                sql.Identifier(login), sql.Literal(password)
            )
        )
        conn.execute(sql.SQL("GRANT aegis_app TO {}").format(sql.Identifier(login)))


def ensure_org(admin_url: str, slug: str) -> UUID:
    org = uuid5(NAMESPACE, slug)
    with psycopg.connect(admin_url, autocommit=True) as conn:
        conn.execute(
            "INSERT INTO organizations (id, slug) VALUES (%s, %s) ON CONFLICT (id) DO NOTHING",
            (org, slug),
        )
    return org


async def ingest(app_url: str, org: UUID, settings: Settings) -> int:
    bucket = TenantTokenBucket(rate_per_second=settings.max_rpm / 60, burst_capacity=10.0)
    pool = create_pool(settings.model_copy(update={"database_url": SecretStr(app_url)}))
    await pool.open(wait=True, timeout=15.0)
    inserted = 0
    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            embedder = build_embedder(settings, client, bucket)
            for title, chunks in POLICIES.items():
                doc_id = uuid5(org, title)
                embeddings = [to_halfvec(await embedder.embed_query(text)) for text in chunks]
                async with tenant_transaction(pool, TenantId(org)) as conn:
                    await conn.execute(
                        "INSERT INTO documents (id, organization_id, external_ref, title,"
                        " sha256_digest, metadata) VALUES (%s, %s, %s, %s, %s, %s)"
                        " ON CONFLICT (organization_id, external_ref) DO NOTHING",
                        (
                            doc_id,
                            org,
                            title.lower().replace(" ", "-"),
                            title,
                            hashlib.sha256("\n".join(chunks).encode()).hexdigest(),
                            Jsonb({"embedding_model": settings.embedding_provider}),
                        ),
                    )
                    for index, (text, embedding) in enumerate(zip(chunks, embeddings, strict=True)):
                        cur = await conn.execute(
                            "INSERT INTO document_chunks (id, organization_id, document_id,"
                            " chunk_index, page_number, content, token_count, embedding)"
                            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
                            " ON CONFLICT (organization_id, document_id, chunk_index) DO NOTHING",
                            (
                                uuid5(doc_id, str(index)),
                                org,
                                doc_id,
                                index,
                                1,
                                text,
                                max(1, len(text.split())),
                                embedding,
                            ),
                        )
                        inserted += cur.rowcount
    finally:
        await pool.close()
    return inserted


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--admin-url", required=True, help="superuser DSN of the Postgres server")
    parser.add_argument("--database", default="aegis")
    parser.add_argument("--login", default="aegis_login")
    parser.add_argument("--password", default=None, help="default: random, printed once")
    parser.add_argument("--org-slug", default="acme-demo")
    parser.add_argument(
        "--embedder",
        choices=["fake", "ollama", "gemini"],
        default=None,
        help="default: AEGIS_EMBEDDING_PROVIDER (fake). Must match the server's setting.",
    )
    args = parser.parse_args()

    settings = Settings()
    if args.embedder:
        settings = settings.model_copy(update={"embedding_provider": args.embedder})
    password = args.password or secrets.token_urlsafe(18)

    admin_url = ensure_database(args.admin_url, args.database)
    applied = apply_migrations(admin_url)
    ensure_login(admin_url, args.login, password)
    org = ensure_org(admin_url, args.org_slug)
    root = conninfo_to_dict(admin_url)
    app_url = (
        f"postgresql://{args.login}:{password}@{root.get('host', 'localhost')}:"
        f"{root.get('port', 5432)}/{args.database}"
    )
    inserted = asyncio.run(ingest(app_url, org, settings))

    print(f"migrations applied: {applied or 'none (up to date)'}")
    print(f"chunks inserted: {inserted} (embedder: {settings.embedding_provider})")
    print(f"organization_id: {org}")
    tenant_key = derive_webhook_secret(settings.webhook_master_key.get_secret_value(), org, 1)
    print(f"tenant webhook key (v1; give to the tenant, never the master key): {tenant_key}")
    print("\nAdd to .env:")
    print("AEGIS_STORAGE_BACKEND=postgres")
    print(f"AEGIS_DATABASE_URL={app_url}")
    print("AEGIS_WORKER_ENABLED=true")


if __name__ == "__main__":
    main()
