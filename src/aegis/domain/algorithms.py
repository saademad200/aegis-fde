from __future__ import annotations

import heapq
import math
import time
from collections.abc import Sequence
from dataclasses import dataclass
from uuid import UUID

from aegis.domain.models import RetrievedChunk


def reciprocal_rank_fusion(
    dense_ids: Sequence[UUID],
    lexical_ids: Sequence[UUID],
    k: int = 60,
    top_n: int = 12,
) -> list[tuple[UUID, float]]:
    """Fuse dense and lexical ranked lists using Reciprocal Rank Fusion (k=60).

    Complexity: O(K log K) time, O(K) space where K = len(dense_ids) + len(lexical_ids).
    """
    if k <= 0:
        raise ValueError("RRF constant k must be positive")
    scores: dict[UUID, float] = {}
    for rank, item_id in enumerate(dense_ids, start=1):
        scores[item_id] = scores.get(item_id, 0.0) + 1.0 / (k + rank)
    for rank, item_id in enumerate(lexical_ids, start=1):
        scores[item_id] = scores.get(item_id, 0.0) + 1.0 / (k + rank)
    return heapq.nlargest(top_n, scores.items(), key=lambda pair: pair[1])


def greedy_knapsack_pack(
    chunks: Sequence[RetrievedChunk],
    max_tokens: int,
) -> list[RetrievedChunk]:
    """Pack chunks by utility-per-token (rrf_score / token_count) with top-1 anchor guarantee.

    Complexity: O(K log K) time, O(K) space.
    """
    if max_tokens <= 0 or not chunks:
        return []

    ranked_by_score = sorted(chunks, key=lambda c: c.rrf_score, reverse=True)
    selected: list[RetrievedChunk] = []
    used_tokens = 0
    seen_ids: set[UUID] = set()

    # Mandatory top-1 highest-RRF anchor if it fits within budget
    top_chunk = ranked_by_score[0]
    if top_chunk.token_count <= max_tokens:
        selected.append(top_chunk)
        used_tokens += top_chunk.token_count
        seen_ids.add(top_chunk.chunk_id)

    remaining = [c for c in ranked_by_score[1:] if c.chunk_id not in seen_ids]
    remaining.sort(key=lambda c: c.rrf_score / c.token_count, reverse=True)

    for chunk in remaining:
        if used_tokens + chunk.token_count <= max_tokens:
            selected.append(chunk)
            used_tokens += chunk.token_count
            seen_ids.add(chunk.chunk_id)

    return selected


@dataclass(slots=True)
class _BucketState:
    tokens: float
    last_refill: float


class TenantTokenBucket:
    """O(1) time, O(T) space Token Bucket rate limiter for free-tier RPM protection."""

    def __init__(self, rate_per_second: float, burst_capacity: float) -> None:
        if rate_per_second <= 0 or burst_capacity <= 0:
            raise ValueError("rate_per_second and burst_capacity must be positive")
        self._rate = rate_per_second
        self._capacity = burst_capacity
        self._buckets: dict[UUID, _BucketState] = {}

    def allow(self, tenant_id: UUID, cost: float = 1.0, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        state = self._buckets.get(tenant_id)
        if state is None:
            state = _BucketState(tokens=self._capacity, last_refill=ts)
            self._buckets[tenant_id] = state
        else:
            elapsed = max(0.0, ts - state.last_refill)
            state.tokens = min(self._capacity, state.tokens + elapsed * self._rate)
            state.last_refill = ts

        if state.tokens >= cost:
            state.tokens -= cost
            return True
        return False

    def retry_after(self, tenant_id: UUID, cost: float = 1.0, now: float | None = None) -> float:
        """Seconds until `cost` tokens are available, without consuming any. O(1)."""
        if cost > self._capacity:
            return math.inf
        state = self._buckets.get(tenant_id)
        if state is None:
            return 0.0
        ts = time.monotonic() if now is None else now
        tokens = min(self._capacity, state.tokens + max(0.0, ts - state.last_refill) * self._rate)
        return 0.0 if tokens >= cost else (cost - tokens) / self._rate


def scan_suspicious_markers(text: str, markers: Sequence[str]) -> list[str]:
    """Single-pass O(L * M) lowercase substring scanner; no regex backtracking (ReDoS-safe).

    Runs of whitespace (line breaks, tabs, repeated spaces) collapse to one space first, so a
    marker split across a wrapped line in a Markdown file is still found.
    """
    lowered = " ".join(text.lower().split())
    found: list[str] = []
    for marker in markers:
        if " ".join(marker.lower().split()) in lowered:
            found.append(marker)
    return found
