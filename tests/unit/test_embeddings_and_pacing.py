from __future__ import annotations

import math
from uuid import uuid4

import pytest

from aegis.adapters.fake_adapters import HashingFakeEmbedder, hashing_embedding
from aegis.adapters.postgres_store import to_halfvec
from aegis.adapters.resilience import pace
from aegis.domain.algorithms import TenantTokenBucket
from aegis.domain.errors import EmbeddingDimensionError, RateLimitExceededError
from aegis.domain.models import EMBEDDING_DIM


def test_to_halfvec_rejects_wrong_dimension() -> None:
    with pytest.raises(EmbeddingDimensionError, match="768"):
        to_halfvec([0.1] * 767)


@pytest.mark.parametrize("bad", [math.nan, math.inf, 70000.0])
def test_to_halfvec_rejects_nan_and_overflow(bad: float) -> None:
    values = [0.0] * EMBEDDING_DIM
    values[10] = bad
    with pytest.raises(EmbeddingDimensionError):
        to_halfvec(values)


def test_to_halfvec_accepts_valid_embedding() -> None:
    assert to_halfvec(hashing_embedding("p1 outage")).dimensions() == EMBEDDING_DIM


async def test_hashing_embedder_is_deterministic_unit_norm_and_768d() -> None:
    embedder = HashingFakeEmbedder()
    first = await embedder.embed_query("P1 incident triage SLA")
    second = await embedder.embed_query("P1 incident triage SLA")
    assert list(first) == list(second)
    assert len(first) == EMBEDDING_DIM
    assert math.isclose(sum(v * v for v in first), 1.0, rel_tol=1e-9)


def test_hashing_embedder_similarity_tracks_token_overlap() -> None:
    def cos(a: str, b: str) -> float:
        return sum(x * y for x, y in zip(hashing_embedding(a), hashing_embedding(b), strict=True))

    assert cos("p1 incident triage", "p1 incident triage deadline") > cos(
        "p1 incident triage", "refund invoice billing"
    )


def test_retry_after_is_zero_when_tokens_available_and_does_not_consume() -> None:
    bucket = TenantTokenBucket(rate_per_second=1.0, burst_capacity=1.0)
    key = uuid4()
    assert bucket.retry_after(key, now=0.0) == 0.0
    assert bucket.allow(key, now=0.0) is True
    assert bucket.retry_after(key, now=0.0) == pytest.approx(1.0)
    assert bucket.retry_after(key, now=0.25) == pytest.approx(0.75)
    assert bucket.retry_after(key, cost=5.0) == math.inf


async def test_pace_sleeps_until_a_token_is_available() -> None:
    clock = [100.0]
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        clock[0] += seconds

    bucket = TenantTokenBucket(rate_per_second=0.5, burst_capacity=1.0)
    key = uuid4()
    await pace(bucket, key, sleep=fake_sleep, clock=lambda: clock[0])
    assert slept == []
    await pace(bucket, key, sleep=fake_sleep, clock=lambda: clock[0])
    assert slept == [pytest.approx(2.0)]


async def test_pace_raises_when_wait_exceeds_budget() -> None:
    async def never_sleep(seconds: float) -> None:  # pragma: no cover - must not be reached
        raise AssertionError("pace should give up before sleeping")

    bucket = TenantTokenBucket(rate_per_second=0.01, burst_capacity=1.0)
    key = uuid4()
    assert bucket.allow(key, now=0.0)
    with pytest.raises(RateLimitExceededError):
        await pace(bucket, key, max_wait_s=10.0, sleep=never_sleep, clock=lambda: 0.0)
