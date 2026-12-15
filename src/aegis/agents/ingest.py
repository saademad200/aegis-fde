"""Ingest a tenant's documents: chunk, screen, embed, then store, one document at a time.

The service is the same for every backend: `DocumentStore` decides where chunks live
(Postgres under RLS, or the in-memory index) and `EmbeddingProvider` decides how they are
embedded. A document is skipped when its text and the embedding model are both unchanged, so
re-running an ingest is cheap and never mixes embedding models inside one document.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Final, Literal

from aegis.domain.algorithms import scan_suspicious_markers
from aegis.domain.documents import (
    DEFAULT_MAX_TOKENS,
    DEFAULT_OVERLAP_TOKENS,
    DocumentRecord,
    EmbeddedChunk,
    SourceDocument,
    chunk_document,
    deduplicate,
)
from aegis.domain.errors import EmbeddingDimensionError
from aegis.domain.models import EMBEDDING_DIM, TenantId
from aegis.ports.interfaces import DocumentStore, EmbeddingProvider
from aegis.security.guardrails import INJECTION_MARKERS

DocumentStatus = Literal["ingested", "unchanged", "empty"]
MAX_CHUNKS_PER_DOCUMENT: Final = 2_000


@dataclass(frozen=True, slots=True)
class FlaggedChunk:
    """A stored chunk that contains an injection marker. Retrieval will quarantine it."""

    external_ref: str
    chunk_index: int
    markers: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DocumentResult:
    external_ref: str
    title: str
    status: DocumentStatus
    chunks: int
    duplicates_dropped: int


@dataclass(frozen=True, slots=True)
class IngestReport:
    documents: tuple[DocumentResult, ...]
    flagged: tuple[FlaggedChunk, ...]

    def count(self, status: DocumentStatus) -> int:
        return sum(1 for doc in self.documents if doc.status == status)

    @property
    def chunks_written(self) -> int:
        return sum(doc.chunks for doc in self.documents if doc.status == "ingested")

    @property
    def duplicates_dropped(self) -> int:
        return sum(doc.duplicates_dropped for doc in self.documents)


class DocumentIngestor:
    def __init__(
        self,
        store: DocumentStore,
        embedder: EmbeddingProvider,
        *,
        embedding_model: str,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        overlap_tokens: int = DEFAULT_OVERLAP_TOKENS,
    ) -> None:
        self._store = store
        self._embedder = embedder
        self._embedding_model = embedding_model
        self._max_tokens = max_tokens
        self._overlap_tokens = overlap_tokens

    async def ingest(self, tenant: TenantId, sources: Iterable[SourceDocument]) -> IngestReport:
        results: list[DocumentResult] = []
        flagged: list[FlaggedChunk] = []
        seen: set[str] = set()  # chunk texts already kept in this run, across documents
        for source in sources:
            result, marks = await self._ingest_one(tenant, source, seen)
            results.append(result)
            flagged.extend(marks)
        return IngestReport(documents=tuple(results), flagged=tuple(flagged))

    async def _ingest_one(
        self, tenant: TenantId, source: SourceDocument, seen: set[str]
    ) -> tuple[DocumentResult, Sequence[FlaggedChunk]]:
        digest = source.sha256
        stored = await self._store.stored_fingerprint(tenant, source.external_ref)
        if (
            stored is not None
            and stored.sha256 == digest
            and stored.embedding_model == self._embedding_model
        ):
            return self._result(source, "unchanged", 0, 0), ()

        chunks = chunk_document(
            source, max_tokens=self._max_tokens, overlap_tokens=self._overlap_tokens
        )
        if len(chunks) > MAX_CHUNKS_PER_DOCUMENT:
            raise ValueError(
                f"{source.external_ref} produced {len(chunks)} chunks; the limit is "
                f"{MAX_CHUNKS_PER_DOCUMENT} per document. Split the file first."
            )
        keep = deduplicate((chunk.content for chunk in chunks), seen)
        unique = [chunk for chunk, kept in zip(chunks, keep, strict=True) if kept]
        dropped = len(chunks) - len(unique)
        if not unique:
            return self._result(source, "empty", 0, dropped), ()

        embedded: list[EmbeddedChunk] = []
        marks: list[FlaggedChunk] = []
        for index, chunk in enumerate(unique):
            renumbered = replace(chunk, index=index)
            embedded.append(EmbeddedChunk(renumbered, await self._embed(chunk.content)))
            found = scan_suspicious_markers(chunk.content, INJECTION_MARKERS)
            if found:
                marks.append(FlaggedChunk(source.external_ref, index, tuple(found)))

        record = DocumentRecord(
            external_ref=source.external_ref,
            title=source.title,
            sha256=digest,
            embedding_model=self._embedding_model,
            metadata={"media_type": source.media_type, "pages": len(source.pages)},
        )
        await self._store.replace_document(tenant, record, embedded)
        return self._result(source, "ingested", len(embedded), dropped), marks

    async def _embed(self, text: str) -> tuple[float, ...]:
        vector = tuple(float(v) for v in await self._embedder.embed_query(text))
        if len(vector) != EMBEDDING_DIM:
            raise EmbeddingDimensionError(
                f"Expected {EMBEDDING_DIM}-dimensional embedding, got {len(vector)}"
            )
        return vector

    @staticmethod
    def _result(
        source: SourceDocument, status: DocumentStatus, chunks: int, dropped: int
    ) -> DocumentResult:
        return DocumentResult(
            external_ref=source.external_ref,
            title=source.title,
            status=status,
            chunks=chunks,
            duplicates_dropped=dropped,
        )
