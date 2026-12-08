"""TenantKeyRegistry adapters: in-memory (dev and tests) and a bounded TTL cache (ADR-011)."""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from typing import Final
from uuid import UUID

from aegis.domain.models import WebhookKeyState
from aegis.ports.interfaces import TenantKeyRegistry

DEFAULT_TTL_SECONDS: Final = 30.0
DEFAULT_MAX_ENTRIES: Final = 10_000


class InMemoryTenantKeyRegistry:
    """Dict-backed registry. With `auto_provision`, unknown tenants get key version 1.

    Auto-provisioning is for memory-mode development only: every tenant still has its own
    derived key, but any organization id is accepted. Postgres mode never auto-provisions.
    """

    def __init__(
        self,
        states: Mapping[UUID, WebhookKeyState] | None = None,
        *,
        auto_provision: bool = True,
    ) -> None:
        self._states: dict[UUID, WebhookKeyState] = dict(states or {})
        self._auto_provision = auto_provision

    async def get_webhook_keys(self, organization_id: UUID) -> WebhookKeyState | None:
        state = self._states.get(organization_id)
        if state is None and self._auto_provision:
            state = WebhookKeyState(organization_id=organization_id, current_version=1)
            self._states[organization_id] = state
        return state

    def rotate(self, organization_id: UUID, *, grace: timedelta, now: datetime) -> int:
        """Same semantics as the SQL `rotate_webhook_key()` function; returns the new version."""
        old = self._states.get(organization_id) or WebhookKeyState(organization_id, 1)
        new_version = old.current_version + 1
        self._states[organization_id] = WebhookKeyState(
            organization_id=organization_id,
            current_version=new_version,
            previous_version=old.current_version,
            previous_expires_at=now + grace,
        )
        return new_version


class CachedTenantKeyRegistry:
    """Decorator: TTL cache with LRU eviction in front of a slower registry.

    Caches misses as well as hits, so floods of unknown organization ids cost one lookup
    per id per TTL. Rotation becomes visible within `ttl_seconds` (the grace window covers it).
    """

    def __init__(
        self,
        inner: TenantKeyRegistry,
        *,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_seconds <= 0 or max_entries < 1:
            raise ValueError("ttl_seconds must be > 0 and max_entries >= 1")
        self._inner = inner
        self._ttl = ttl_seconds
        self._max = max_entries
        self._clock = clock
        self._entries: OrderedDict[UUID, tuple[float, WebhookKeyState | None]] = OrderedDict()

    async def get_webhook_keys(self, organization_id: UUID) -> WebhookKeyState | None:
        now = self._clock()
        cached = self._entries.get(organization_id)
        if cached is not None and cached[0] > now:
            self._entries.move_to_end(organization_id)
            return cached[1]
        state = await self._inner.get_webhook_keys(organization_id)
        self._entries[organization_id] = (now + self._ttl, state)
        self._entries.move_to_end(organization_id)
        while len(self._entries) > self._max:
            self._entries.popitem(last=False)
        return state
