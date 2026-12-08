"""Disposable Postgres+pgvector database per test session.

The session fixture is synchronous on purpose: async pools are bound to an event loop,
and every test runs in its own function-scoped loop, so pools are created per test.
"""

from __future__ import annotations

import os
import secrets
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from uuid import UUID, uuid4

import psycopg
import pytest
from pg_support import PgDatabase, app_settings
from psycopg import sql
from psycopg.conninfo import make_conninfo

from aegis.adapters.postgres_store import AppPool, create_pool

MIGRATIONS = sorted(Path("migrations").glob("*.sql"))
APP_LOGIN = "aegis_app_test"


@pytest.fixture(scope="session")
def database() -> Iterator[PgDatabase]:
    root_url = os.environ["AEGIS_TEST_ADMIN_DATABASE_URL"]
    name = f"aegis_test_{secrets.token_hex(4)}"
    with psycopg.connect(root_url, autocommit=True) as conn:
        conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    admin_url = make_conninfo(root_url, dbname=name)
    try:
        with psycopg.connect(admin_url, autocommit=True) as conn:
            # Emulate Supabase: PostgREST roles that receive default grants on `public`.
            for role in ("anon", "authenticated"):
                conn.execute(
                    sql.SQL(
                        "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = {r})"
                        " THEN CREATE ROLE {i} NOLOGIN; END IF; END $$"
                    ).format(r=sql.Literal(role), i=sql.Identifier(role))
                )
            conn.execute(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA public"
                " GRANT ALL ON TABLES TO anon, authenticated"
            )
            conn.execute(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA public"
                " GRANT EXECUTE ON FUNCTIONS TO anon, authenticated"
            )
            for migration in MIGRATIONS:
                conn.execute(migration.read_text(encoding="utf-8").encode())
            conn.execute(
                sql.SQL(
                    "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = {r})"
                    " THEN CREATE ROLE {i} LOGIN PASSWORD {p}; END IF; END $$"
                ).format(
                    r=sql.Literal(APP_LOGIN), i=sql.Identifier(APP_LOGIN), p=sql.Literal(APP_LOGIN)
                )
            )
            conn.execute(sql.SQL("GRANT aegis_app TO {}").format(sql.Identifier(APP_LOGIN)))
        yield PgDatabase(
            admin_url=admin_url,
            app_url=make_conninfo(admin_url, user=APP_LOGIN, password=APP_LOGIN),
        )
    finally:
        with psycopg.connect(root_url, autocommit=True) as conn:
            conn.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
def orgs(database: PgDatabase) -> tuple[UUID, UUID]:
    """Two fresh tenants per test, so tests never observe each other's rows."""
    alpha, beta = uuid4(), uuid4()
    with psycopg.connect(database.admin_url, autocommit=True) as conn:
        for org in (alpha, beta):
            conn.execute(
                "INSERT INTO organizations (id, slug) VALUES (%s, %s)",
                (org, f"org-{org.hex[:12]}"),
            )
    return alpha, beta


@pytest.fixture
async def pool(database: PgDatabase) -> AsyncIterator[AppPool]:
    p = create_pool(app_settings(database.app_url))
    await p.open(wait=True, timeout=10.0)
    try:
        yield p
    finally:
        await p.close()
