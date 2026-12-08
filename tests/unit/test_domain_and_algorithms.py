from __future__ import annotations

from uuid import uuid4

import pytest

from aegis.domain.algorithms import (
    TenantTokenBucket,
    greedy_knapsack_pack,
    reciprocal_rank_fusion,
)
from aegis.domain.errors import IllegalTransitionError
from aegis.domain.models import RetrievedChunk, RunState, TenantId, WorkflowRun


def test_fsm_enforces_legal_transitions_and_blocks_skips() -> None:
    run = WorkflowRun(run_id=uuid4(), tenant_id=TenantId(uuid4()))
    run.transition_to(RunState.GUARDRAIL_CHECKED)
    run.transition_to(RunState.RETRIEVED)
    with pytest.raises(IllegalTransitionError):
        run.transition_to(RunState.COMPLETED)


def test_rrf_prioritizes_items_present_in_both_lists() -> None:
    shared, dense_only, lex_only = uuid4(), uuid4(), uuid4()
    fused = reciprocal_rank_fusion([dense_only, shared], [lex_only, shared], k=60, top_n=3)
    assert fused[0][0] == shared


def test_greedy_knapsack_packs_within_budget_with_top1_anchor() -> None:
    c1 = RetrievedChunk(uuid4(), uuid4(), "top", token_count=60, page_number=1, rrf_score=0.05)
    c2 = RetrievedChunk(
        uuid4(), uuid4(), "high_density", token_count=20, page_number=2, rrf_score=0.04
    )
    c3 = RetrievedChunk(uuid4(), uuid4(), "too_big", token_count=50, page_number=3, rrf_score=0.045)
    packed = greedy_knapsack_pack([c1, c2, c3], max_tokens=85)
    assert [c.content for c in packed] == ["top", "high_density"]


def test_token_bucket_rate_limits_burst_and_refills() -> None:
    bucket = TenantTokenBucket(rate_per_second=1.0, burst_capacity=2.0)
    tenant = uuid4()
    assert bucket.allow(tenant, now=100.0) is True
    assert bucket.allow(tenant, now=100.0) is True
    assert bucket.allow(tenant, now=100.0) is False
    assert bucket.allow(tenant, now=101.5) is True
