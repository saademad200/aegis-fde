from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest

from aegis.adapters.tenant_keys import CachedTenantKeyRegistry, InMemoryTenantKeyRegistry
from aegis.domain.errors import SecurityViolationError
from aegis.domain.models import WebhookKeyState
from aegis.security.webhook import check_timestamp_window, compute_webhook_signature
from aegis.security.webhook_keys import (
    WEBHOOK_KEY_PREFIX,
    derive_webhook_secret,
    verify_tenant_signature,
)

MASTER = "unit-test-master-key"
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
ORG = UUID("00000000-0000-4000-8000-000000000001")


# --------------------------------------------------------------------------- derivation


def test_derivation_is_deterministic_and_prefixed() -> None:
    first = derive_webhook_secret(MASTER, ORG, 1)
    assert first == derive_webhook_secret(MASTER, ORG, 1)
    assert first.startswith(WEBHOOK_KEY_PREFIX)
    assert len(first) == len(WEBHOOK_KEY_PREFIX) + 64


def test_derived_keys_are_distinct_per_tenant_version_and_master() -> None:
    keys = {
        derive_webhook_secret(MASTER, ORG, 1),
        derive_webhook_secret(MASTER, ORG, 2),
        derive_webhook_secret(MASTER, uuid4(), 1),
        derive_webhook_secret("another-master", ORG, 1),
    }
    assert len(keys) == 4
    assert MASTER not in "".join(keys)


def test_derivation_rejects_non_positive_versions() -> None:
    with pytest.raises(ValueError, match="version"):
        derive_webhook_secret(MASTER, ORG, 0)


# --------------------------------------------------------------------------- verification


def _sign(version: int, ts: int = 1_765_000_000, body: bytes = b"{}") -> str:
    return compute_webhook_signature(derive_webhook_secret(MASTER, ORG, version), ts, body)


def _verify(keys: WebhookKeyState, signature: str, *, now: datetime = NOW) -> int:
    return verify_tenant_signature(
        master_key=MASTER,
        keys=keys,
        timestamp=1_765_000_000,
        signed=b"{}",
        provided_signature=signature,
        now=now,
    )


def test_verify_returns_the_matching_version() -> None:
    state = WebhookKeyState(
        ORG, current_version=3, previous_version=2, previous_expires_at=NOW + timedelta(hours=1)
    )
    assert _verify(state, _sign(3)) == 3
    assert _verify(state, _sign(2)) == 2


def test_previous_key_expires_at_the_end_of_grace() -> None:
    state = WebhookKeyState(ORG, current_version=2, previous_version=1, previous_expires_at=NOW)
    with pytest.raises(SecurityViolationError, match="Invalid webhook HMAC"):
        _verify(state, _sign(1), now=NOW)
    assert _verify(state, _sign(1), now=NOW - timedelta(seconds=1)) == 1


def test_older_versions_and_other_bodies_are_rejected() -> None:
    state = WebhookKeyState(
        ORG, current_version=3, previous_version=2, previous_expires_at=NOW + timedelta(hours=1)
    )
    for bad in (_sign(1), _sign(3, body=b'{"x":1}'), _sign(3, ts=1), "v1=deadbeef", ""):
        with pytest.raises(SecurityViolationError):
            _verify(state, bad)


def test_timestamp_window_is_symmetric() -> None:
    check_timestamp_window(1_000, now=1_300)
    check_timestamp_window(1_300, now=1_000)
    for ts in (699, 1_301):
        with pytest.raises(SecurityViolationError, match="replay window"):
            check_timestamp_window(ts, now=1_000)


# --------------------------------------------------------------------------- key state


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"current_version": 0}, "current_version"),
        ({"current_version": 2, "previous_version": 1}, "set together"),
        ({"current_version": 2, "previous_expires_at": NOW}, "set together"),
        ({"current_version": 2, "previous_version": 2, "previous_expires_at": NOW}, "older"),
    ],
)
def test_key_state_invariants(kwargs: dict[str, object], match: str) -> None:
    with pytest.raises(ValueError, match=match):
        WebhookKeyState(organization_id=ORG, **kwargs)  # type: ignore[arg-type]


def test_in_memory_registry_strict_mode_does_not_provision() -> None:
    registry = InMemoryTenantKeyRegistry(auto_provision=False)
    assert asyncio.run(registry.get_webhook_keys(ORG)) is None


def test_in_memory_rotation_matches_sql_semantics() -> None:
    registry = InMemoryTenantKeyRegistry()
    assert registry.rotate(ORG, grace=timedelta(hours=24), now=NOW) == 2
    assert registry.rotate(ORG, grace=timedelta(hours=1), now=NOW) == 3
    state = asyncio.run(registry.get_webhook_keys(ORG))
    assert state == WebhookKeyState(ORG, 3, 2, NOW + timedelta(hours=1))


# --------------------------------------------------------------------------- cache


class _CountingRegistry:
    def __init__(self, known: set[UUID]) -> None:
        self.known = known
        self.calls: list[UUID] = []

    async def get_webhook_keys(self, organization_id: UUID) -> WebhookKeyState | None:
        self.calls.append(organization_id)
        return WebhookKeyState(organization_id, 1) if organization_id in self.known else None


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_cache_serves_hits_and_misses_until_ttl() -> None:
    stranger = uuid4()
    inner, clock = _CountingRegistry({ORG}), _Clock()
    cache = CachedTenantKeyRegistry(inner, ttl_seconds=30, clock=clock)

    async def lookups() -> None:
        for _ in range(3):
            assert (await cache.get_webhook_keys(ORG)) is not None
            assert (await cache.get_webhook_keys(stranger)) is None
        clock.now = 30.0  # expiry is exclusive
        await cache.get_webhook_keys(ORG)

    asyncio.run(lookups())
    assert inner.calls == [ORG, stranger, ORG]


def test_cache_evicts_least_recently_used() -> None:
    a, b, c = uuid4(), uuid4(), uuid4()
    inner = _CountingRegistry({a, b, c})
    cache = CachedTenantKeyRegistry(inner, max_entries=2, clock=_Clock())

    async def lookups() -> None:
        for org in (a, b, a, c, a, b):  # c evicts b (a was touched); b then misses again
            await cache.get_webhook_keys(org)

    asyncio.run(lookups())
    assert inner.calls == [a, b, c, b]


def test_cache_rejects_nonsense_bounds() -> None:
    with pytest.raises(ValueError, match="ttl_seconds"):
        CachedTenantKeyRegistry(InMemoryTenantKeyRegistry(), ttl_seconds=0)
    with pytest.raises(ValueError, match="max_entries"):
        CachedTenantKeyRegistry(InMemoryTenantKeyRegistry(), max_entries=0)
