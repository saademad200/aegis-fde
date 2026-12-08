"""FORCE ROW LEVEL SECURITY, least-privilege grants, and the append-only ledger, proven live."""

from __future__ import annotations

from uuid import UUID, uuid4

import psycopg
import pytest
from pg_support import PgDatabase, SeedChunk, app_settings, seed_chunks

from aegis.adapters.fake_adapters import hashing_embedding
from aegis.adapters.postgres_store import AppPool, create_pool, tenant_transaction, verify_database
from aegis.domain.errors import InsecureDatabaseRoleError
from aegis.domain.models import TenantId


def _seed_one(database: PgDatabase, org: UUID, text: str) -> UUID:
    return seed_chunks(database.admin_url, org, [SeedChunk(text, hashing_embedding(text))])[0]


async def test_tenant_sees_only_its_own_chunks(
    database: PgDatabase, pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    alpha, beta = orgs
    alpha_chunk = _seed_one(database, alpha, "alpha refund policy")
    _seed_one(database, beta, "beta refund policy")
    async with tenant_transaction(pool, TenantId(alpha)) as conn:
        cur = await conn.execute("SELECT id, organization_id FROM document_chunks")
        rows = await cur.fetchall()
    assert [row["id"] for row in rows] == [alpha_chunk]
    assert {row["organization_id"] for row in rows} == {alpha}


async def test_unscoped_query_returns_zero_rows_not_an_error(
    database: PgDatabase, pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    _seed_one(database, orgs[0], "some policy text")
    async with pool.connection() as conn:
        cur = await conn.execute("SELECT count(*) AS n FROM document_chunks")
        row = await cur.fetchone()
    assert row is not None and row["n"] == 0


async def test_guc_reset_to_empty_string_after_tx_is_fail_closed(
    database: PgDatabase, pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    """After a transaction-local set_config the GUC becomes '' (not NULL) on that connection."""
    _seed_one(database, orgs[0], "policy")
    async with pool.connection() as conn:
        async with conn.transaction():
            await conn.execute("SELECT set_config('app.current_org_id', %s, true)", (str(orgs[0]),))
        cur = await conn.execute(
            "SELECT current_setting('app.current_org_id', true) AS guc,"
            " (SELECT count(*) FROM document_chunks) AS n"
        )
        row = await cur.fetchone()
    assert row is not None and row["guc"] == "" and row["n"] == 0


async def test_with_check_blocks_writing_into_another_tenant(
    pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    alpha, beta = orgs
    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
        async with tenant_transaction(pool, TenantId(alpha)) as conn:
            await conn.execute(
                "INSERT INTO workflow_runs (id, organization_id, idempotency_key, state,"
                " input_payload) VALUES (%s, %s, %s, 'RECEIVED', '{}')",
                (uuid4(), beta, f"cross-{uuid4().hex}"),
            )


async def test_app_role_cannot_mutate_ledger(pool: AppPool, orgs: tuple[UUID, UUID]) -> None:
    for statement in (
        "UPDATE audit_eval_ledger SET model_id = 'x'",
        "DELETE FROM audit_eval_ledger",
        "TRUNCATE audit_eval_ledger",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            async with tenant_transaction(pool, TenantId(orgs[0])) as conn:
                await conn.execute(statement)


def test_ledger_triggers_block_even_the_owner(
    database: PgDatabase, orgs: tuple[UUID, UUID]
) -> None:
    run_id = uuid4()
    with psycopg.connect(database.admin_url, autocommit=True) as conn:
        conn.execute(
            "INSERT INTO workflow_runs (id, organization_id, idempotency_key, state, input_payload)"
            " VALUES (%s, %s, %s, 'COMPLETED', '{}')",
            (run_id, orgs[0], f"ledger-{run_id.hex}"),
        )
        conn.execute(
            "INSERT INTO audit_eval_ledger (organization_id, workflow_run_id, event_type,"
            " model_id, prompt_version, payload_snapshot)"
            " VALUES (%s, %s, 'evaluated', 'm', 'triage-v1', '{}')",
            (orgs[0], run_id),
        )
        for statement in (
            "UPDATE audit_eval_ledger SET model_id = 'tampered'",
            "DELETE FROM audit_eval_ledger",
            "TRUNCATE audit_eval_ledger",
        ):
            with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
                conn.execute(statement)


def test_postgrest_roles_have_no_table_privileges(database: PgDatabase) -> None:
    tables = (
        "organizations",
        "documents",
        "document_chunks",
        "workflow_runs",
        "outbox_jobs",
        "idempotency_keys",
        "audit_eval_ledger",
    )
    with psycopg.connect(database.admin_url) as conn:
        for role in ("anon", "authenticated"):
            for table in tables:
                row = conn.execute(
                    "SELECT has_table_privilege(%s, %s, 'SELECT,INSERT,UPDATE,DELETE')",
                    (role, table),
                ).fetchone()
                assert row is not None and row[0] is False, f"{role} has privileges on {table}"


def test_rls_is_forced_on_every_tenant_table(database: PgDatabase) -> None:
    with psycopg.connect(database.admin_url) as conn:
        rows = conn.execute(
            "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class"
            " WHERE relname IN ('documents','document_chunks','workflow_runs','outbox_jobs',"
            " 'idempotency_keys','audit_eval_ledger')"
        ).fetchall()
    assert len(rows) == 6
    assert all(enabled and forced for _, enabled, forced in rows)


async def test_verify_database_refuses_superuser(database: PgDatabase) -> None:
    admin_pool = create_pool(app_settings(database.admin_url))
    await admin_pool.open(wait=True, timeout=10.0)
    try:
        with pytest.raises(InsecureDatabaseRoleError, match="bypasses Row Level Security"):
            await verify_database(admin_pool)
    finally:
        await admin_pool.close()


async def test_verify_database_accepts_app_role_and_detects_iterative_scan(pool: AppPool) -> None:
    caps = await verify_database(pool)
    assert caps.iterative_scan is True
    assert caps.vector_version.startswith("0.")
