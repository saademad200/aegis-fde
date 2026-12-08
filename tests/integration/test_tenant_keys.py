"""Per-tenant webhook keys (ADR-011), proven live: registry reads, rotation, privileges."""

from __future__ import annotations

import json
import time
from uuid import UUID, uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from pg_support import PgDatabase, app_settings

from aegis.adapters.postgres_store import AppPool, PostgresTenantKeyRegistry
from aegis.domain.models import WebhookKeyState
from aegis.protocols.rest_api import create_app
from aegis.security.webhook import compute_webhook_signature
from aegis.security.webhook_keys import derive_webhook_secret


def _rotate(database: PgDatabase, org: UUID, grace: str) -> int:
    with psycopg.connect(database.admin_url, autocommit=True) as conn:
        row = conn.execute("SELECT rotate_webhook_key(%s, %s::interval)", (org, grace)).fetchone()
    assert row is not None
    return int(row[0])


async def test_registry_reads_versions_and_returns_none_for_unknown(
    pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    alpha, _ = orgs
    registry = PostgresTenantKeyRegistry(pool)
    assert await registry.get_webhook_keys(alpha) == WebhookKeyState(alpha, 1)
    assert await registry.get_webhook_keys(uuid4()) is None


async def test_rotation_keeps_previous_version_for_grace(
    database: PgDatabase, pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    alpha, beta = orgs
    assert _rotate(database, alpha, "1 hour") == 2
    assert _rotate(database, alpha, "2 hours") == 3
    state = await PostgresTenantKeyRegistry(pool).get_webhook_keys(alpha)
    assert state is not None
    assert (state.current_version, state.previous_version) == (3, 2)
    assert state.previous_expires_at is not None
    untouched = await PostgresTenantKeyRegistry(pool).get_webhook_keys(beta)
    assert untouched == WebhookKeyState(beta, 1)


def test_rotation_validates_grace_and_organization(
    database: PgDatabase, orgs: tuple[UUID, UUID]
) -> None:
    alpha, _ = orgs
    with pytest.raises(psycopg.errors.RaiseException, match="grace"):
        _rotate(database, alpha, "31 days")
    with pytest.raises(psycopg.errors.RaiseException, match="not found"):
        _rotate(database, uuid4(), "1 hour")


async def test_app_role_cannot_rotate_or_rewrite_keys(
    pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    alpha, _ = orgs
    async with pool.connection() as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            await conn.execute("SELECT rotate_webhook_key(%s)", (alpha,))
    async with pool.connection() as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            await conn.execute(
                "UPDATE organizations SET webhook_key_version = 1 WHERE id = %s", (alpha,)
            )


def test_only_the_owner_can_execute_rotation(database: PgDatabase) -> None:
    with psycopg.connect(database.admin_url) as conn:
        for role in ("aegis_app", "anon", "authenticated"):
            row = conn.execute(
                "SELECT has_function_privilege(%s, %s, 'EXECUTE')",
                (role, "rotate_webhook_key(uuid, interval)"),
            ).fetchone()
            assert row == (False,), f"{role} can execute rotate_webhook_key"


def test_check_constraint_rejects_inconsistent_key_state(
    database: PgDatabase, orgs: tuple[UUID, UUID]
) -> None:
    alpha, _ = orgs
    with psycopg.connect(database.admin_url, autocommit=True) as conn:
        for statement in (
            "UPDATE organizations SET webhook_key_version = 0 WHERE id = %s",
            # previous version without an expiry
            "UPDATE organizations SET webhook_prev_key_version = 1 WHERE id = %s",
            # previous version not older than the current one
            "UPDATE organizations SET webhook_prev_key_version = 5,"
            " webhook_prev_key_expires_at = now() WHERE id = %s",
        ):
            with pytest.raises(psycopg.errors.CheckViolation):
                conn.execute(statement, (alpha,))


def test_secret_hash_column_is_gone(database: PgDatabase) -> None:
    with psycopg.connect(database.admin_url) as conn:
        row = conn.execute(
            "SELECT count(*) FROM information_schema.columns"
            " WHERE table_name = 'organizations' AND column_name = 'webhook_secret_hash'"
        ).fetchone()
    assert row == (0,)


def test_runtime_authenticates_each_tenant_with_its_own_key(
    database: PgDatabase, orgs: tuple[UUID, UUID]
) -> None:
    alpha, beta = orgs
    master = "integration-master-key"
    settings = app_settings(database.app_url, webhook_master_key=master)

    def post(org: UUID, signer: UUID, version: int = 1) -> int:
        body = json.dumps(
            {
                "organization_id": str(org),
                "idempotency_key": f"idem-{uuid4().hex}",
                "query": "P1 SLA?",
            }
        ).encode()
        ts = int(time.time())
        secret = derive_webhook_secret(master, signer, version)
        response = client.post(
            "/api/v1/triage",
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-Aegis-Organization": str(org),
                "X-Aegis-Timestamp": str(ts),
                "X-Aegis-Signature": compute_webhook_signature(secret, ts, body),
            },
        )
        return response.status_code

    with TestClient(create_app(settings=settings)) as client:
        assert post(alpha, alpha) == 202
        assert post(beta, beta) == 202
        assert post(beta, alpha) == 401  # alpha's key cannot act for beta
        assert post(alpha, alpha, version=2) == 401  # not rotated yet
        stranger = uuid4()
        assert post(stranger, stranger) == 401  # derivable, but not a registered tenant
