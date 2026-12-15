"""In-memory, tenant-scoped document store and hybrid retriever (no database, no network).

It is the in-memory twin of `PostgresDocumentStore` + `PostgresHybridRetriever`: every read and
write names one tenant and sees only that tenant's chunks. Ranking mirrors the Postgres shape
(a dense list and a lexical list fused by RRF, k=60), with two honest differences:

* dense scores are cosine similarity over whatever embedder it is given. With the offline
  hashing embedder that is word matching, not meaning;
* the lexical list ranks chunks by how many of the query's topic words they contain (any
  word matches), whereas Postgres `websearch_to_tsquery` requires every word.

Isolation here is enforced by this class, in one process. The Postgres adapter is the one
whose isolation the database enforces (FORCE ROW LEVEL SECURITY).
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final
from uuid import UUID, uuid4

from aegis.domain.algorithms import reciprocal_rank_fusion
from aegis.domain.documents import (
    DocumentFingerprint,
    DocumentRecord,
    EmbeddedChunk,
    content_terms,
)
from aegis.domain.models import RetrievedChunk, TenantId
from aegis.ports.interfaces import EmbeddingProvider

RRF_K: Final = 60


@dataclass(frozen=True, slots=True)
class _StoredChunk:
    chunk_id: UUID
    index: int
    content: str
    token_count: int
    page_number: int | None
    embedding: tuple[float, ...]
    terms: frozenset[str]


@dataclass(frozen=True, slots=True)
class _StoredDocument:
    document_id: UUID
    record: DocumentRecord
    chunks: tuple[_StoredChunk, ...]


class InMemoryDocumentIndex:
    """DocumentStore and HybridRetriever over per-tenant dictionaries."""

    def __init__(self, embedder: EmbeddingProvider, *, candidates: int = 40) -> None:
        self._embedder = embedder
        self._candidates = candidates
        self._tenants: dict[UUID, dict[str, _StoredDocument]] = {}

    async def stored_fingerprint(
        self, tenant: TenantId, external_ref: str
    ) -> DocumentFingerprint | None:
        stored = self._tenants.get(tenant.value, {}).get(external_ref)
        if stored is None:
            return None
        return DocumentFingerprint(stored.record.sha256, stored.record.embedding_model)

    async def replace_document(
        self, tenant: TenantId, document: DocumentRecord, chunks: Sequence[EmbeddedChunk]
    ) -> UUID:
        documents = self._tenants.setdefault(tenant.value, {})
        previous = documents.get(document.external_ref)
        document_id = previous.document_id if previous is not None else uuid4()
        documents[document.external_ref] = _StoredDocument(
            document_id=document_id,
            record=document,
            chunks=tuple(
                _StoredChunk(
                    chunk_id=uuid4(),
                    index=item.chunk.index,
                    content=item.chunk.content,
                    token_count=item.chunk.token_count,
                    page_number=item.chunk.page_number,
                    embedding=item.embedding,
                    terms=content_terms(item.chunk.content),
                )
                for item in chunks
            ),
        )
        return document_id

    def chunk_count(self, tenant: TenantId) -> int:
        return sum(len(doc.chunks) for doc in self._tenants.get(tenant.value, {}).values())

    async def search_rrf(
        self,
        *,
        tenant_id: TenantId,
        query: str,
        top_k: int = 12,
    ) -> Sequence[RetrievedChunk]:
        documents = list(self._tenants.get(tenant_id.value, {}).values())
        rows = [(doc, chunk) for doc in documents for chunk in doc.chunks]
        if not rows:
            return []
        query_vector = tuple(float(v) for v in await self._embedder.embed_query(query))
        query_terms = content_terms(query)

        by_id = {chunk.chunk_id: (doc, chunk) for doc, chunk in rows}
        dense = sorted(
            rows, key=lambda row: (-_cosine(query_vector, row[1].embedding), str(row[1].chunk_id))
        )
        lexical_scores = [
            (len(query_terms & chunk.terms), chunk.chunk_id)
            for _, chunk in rows
            if query_terms & chunk.terms
        ]
        lexical = sorted(lexical_scores, key=lambda pair: (-pair[0], str(pair[1])))
        fused = reciprocal_rank_fusion(
            [chunk.chunk_id for _, chunk in dense[: self._candidates]],
            [chunk_id for _, chunk_id in lexical[: self._candidates]],
            k=RRF_K,
            top_n=top_k,
        )
        results: list[RetrievedChunk] = []
        for chunk_id, score in fused:
            doc, chunk = by_id[chunk_id]
            results.append(
                RetrievedChunk(
                    chunk_id=chunk.chunk_id,
                    document_id=doc.document_id,
                    content=chunk.content,
                    token_count=chunk.token_count,
                    page_number=chunk.page_number,
                    rrf_score=score,
                    document_title=doc.record.title,
                    chunk_index=chunk.index,
                )
            )
        return results


def _cosine(a: Sequence[float], b: Sequence[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    norm = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return dot / norm if norm else 0.0
