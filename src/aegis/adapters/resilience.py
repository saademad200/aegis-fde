"""Shared provider resilience: circuit breaker, full-jitter retries, token-bucket pacing."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Final, TypeVar
from uuid import UUID

import httpx
from tenacity import AsyncRetrying, retry_if_exception_type, stop_after_attempt
from tenacity.wait import wait_base, wait_random_exponential

from aegis.domain.algorithms import TenantTokenBucket
from aegis.domain.errors import (
    CircuitOpenError,
    ProviderRateLimitError,
    ProviderTransientError,
    ProviderUnavailableError,
    RateLimitExceededError,
)

T = TypeVar("T")

RETRYABLE: Final[tuple[type[Exception], ...]] = (ProviderRateLimitError, ProviderTransientError)
# Full jitter: sleep ~ U(0, min(8s, 0.5 * 2^attempt)). Decorrelates synchronized retry storms.
DEFAULT_WAIT: Final[wait_base] = wait_random_exponential(multiplier=0.5, max=8.0)
# Provider quotas (e.g. Gemini free tier) are per project, not per tenant: one shared bucket key.
GLOBAL_KEY: Final = UUID(int=0)

Sleep = Callable[[float], Awaitable[None]]
Clock = Callable[[], float]


class SimpleCircuitBreaker:
    """Opens after N consecutive transient failures; fails fast during the cooldown window."""

    def __init__(
        self,
        failure_threshold: int = 5,
        cooldown_seconds: float = 30.0,
        clock: Clock = time.monotonic,
    ) -> None:
        self._threshold = failure_threshold
        self._cooldown = cooldown_seconds
        self._clock = clock
        self._failures = 0
        self._opened_at: float | None = None

    @property
    def is_open(self) -> bool:
        return self._opened_at is not None

    def check(self) -> None:
        if self._opened_at is None:
            return
        if self._clock() - self._opened_at >= self._cooldown:
            self._opened_at = None  # half-open: let the next call probe the provider
            self._failures = self._threshold - 1
            return
        raise CircuitOpenError("Upstream provider circuit breaker is open")

    def record_success(self) -> None:
        self._failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._failures += 1
        if self._failures >= self._threshold:
            self._opened_at = self._clock()


async def resilient_call(
    operation: Callable[[], Awaitable[T]],
    *,
    breaker: SimpleCircuitBreaker,
    wait: wait_base = DEFAULT_WAIT,
    max_attempts: int = 3,
) -> T:
    """Breaker-guarded call with bounded full-jitter retries on 429 and transient errors only."""

    async def attempt() -> T:
        breaker.check()  # CircuitOpenError is not retryable: fail fast, spend nothing
        try:
            result = await operation()
        except ProviderTransientError:
            breaker.record_failure()
            raise
        breaker.record_success()
        return result

    retrying = AsyncRetrying(
        retry=retry_if_exception_type(RETRYABLE),
        wait=wait,
        stop=stop_after_attempt(max_attempts),
        reraise=True,
    )
    return await retrying(attempt)


async def pace(
    bucket: TenantTokenBucket,
    key: UUID,
    *,
    cost: float = 1.0,
    max_wait_s: float = 10.0,
    sleep: Sleep = asyncio.sleep,
    clock: Clock = time.monotonic,
) -> None:
    """Block until the bucket admits `cost`, or raise once waiting would exceed `max_wait_s`."""
    deadline = clock() + max_wait_s
    while not bucket.allow(key, cost, now=clock()):
        wait_s = bucket.retry_after(key, cost, now=clock())
        if clock() + wait_s > deadline:
            raise RateLimitExceededError(
                f"Provider RPM budget exhausted; next slot in {wait_s:.1f}s"
            )
        await sleep(wait_s)


def raise_for_provider_status(response: httpx.Response, provider: str) -> None:
    """Map HTTP status to the retry taxonomy: 429 retry, 5xx retry + breaker, 4xx fail."""
    status = response.status_code
    if status == 429:
        raise ProviderRateLimitError(f"{provider} rate limit (HTTP 429)")
    if status >= 500:
        raise ProviderTransientError(f"{provider} transient failure (HTTP {status})")
    if status >= 400:
        raise ProviderUnavailableError(f"{provider} rejected the request (HTTP {status})")


async def post_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    provider: str,
    json_body: object,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    try:
        response = await client.post(url, json=json_body, headers=headers)
    except httpx.TransportError as exc:  # timeouts, resets, DNS: retryable
        raise ProviderTransientError(f"{provider} transport error: {type(exc).__name__}") from exc
    raise_for_provider_status(response, provider)
    return response
