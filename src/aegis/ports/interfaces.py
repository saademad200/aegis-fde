from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Protocol

from aegis.domain.models import RetrievedChunk, TenantId, TokenBudget


class LLMProvider(Protocol):
    async def generate_structured(
        self,
        *,
        system_prompt: str,
        untrusted_xml: str,
        budget: TokenBudget,
    ) -> dict[str, Any]: ...


class HybridRetriever(Protocol):
    async def search_rrf(
        self,
        *,
        tenant_id: TenantId,
        query: str,
        top_k: int = 12,
    ) -> Sequence[RetrievedChunk]: ...
