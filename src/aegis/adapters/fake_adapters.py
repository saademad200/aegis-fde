from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from uuid import uuid4

from aegis.domain.models import RetrievedChunk, TenantId, TokenBudget


class DeterministicFakeLLM:
    """Zero-cost deterministic LLM adapter obeying the LLMProvider Protocol for CI tests."""

    async def generate_structured(
        self,
        *,
        system_prompt: str,
        untrusted_xml: str,
        budget: TokenBudget,
    ) -> dict[str, Any]:
        _ = (system_prompt, budget)
        return {
            "summary": "Grounded triage decision generated from tenant citations.",
            "confidence_score": 0.92,
            "recommended_action": "COMPLETED",
            "input_preview_len": len(untrusted_xml),
        }


class InMemoryHybridRetriever:
    """Deterministic HybridRetriever adapter for local development and unit tests."""

    def __init__(self, chunks: Sequence[RetrievedChunk] | None = None) -> None:
        self._chunks = list(chunks) if chunks is not None else [
            RetrievedChunk(
                chunk_id=uuid4(),
                document_id=uuid4(),
                content="Enterprise SLA Policy Section 4.2: P1 incidents require 15-minute triage.",
                token_count=18,
                page_number=4,
                rrf_score=0.032,
            )
        ]

    async def search_rrf(
        self,
        *,
        tenant_id: TenantId,
        query: str,
        top_k: int = 12,
    ) -> Sequence[RetrievedChunk]:
        _ = (tenant_id, query)
        return self._chunks[:top_k]
