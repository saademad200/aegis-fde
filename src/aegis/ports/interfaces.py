"""Hexagonal ports: the only contracts the domain and agents depend on (ADR-001).

Adapters satisfy these structurally (`typing.Protocol`), so there is no inheritance
coupling and no DI framework: `bootstrap.py` wires concrete adapters explicitly.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any, Protocol
from uuid import UUID

from aegis.domain.compliance.advisories import AdvisoryLookup
from aegis.domain.compliance.ledger import (
    FindingObservation,
    StoredDossier,
    StoredFinding,
    WatchlistSummary,
)
from aegis.domain.compliance.watchlist import RefreshCandidate, WatchlistSource
from aegis.domain.documents import DocumentFingerprint, DocumentRecord, EmbeddedChunk
from aegis.domain.models import (
    ClaimedJob,
    EnqueueResult,
    LLMResult,
    RetrievedChunk,
    RunOutcome,
    RunView,
    TenantId,
    TokenBudget,
    WebhookKeyState,
)
from aegis.semantic.compiler import CompiledMetricQuery


class LLMProvider(Protocol):
    """Strategy port: Ollama, Gemini, or a deterministic fake are interchangeable."""

    async def generate_structured(
        self,
        *,
        system_prompt: str,
        untrusted_xml: str,
        budget: TokenBudget,
    ) -> LLMResult: ...


class EmbeddingProvider(Protocol):
    """Returns exactly EMBEDDING_DIM floats for a retrieval query."""

    async def embed_query(self, text: str) -> Sequence[float]: ...


class HybridRetriever(Protocol):
    async def search_rrf(
        self,
        *,
        tenant_id: TenantId,
        query: str,
        top_k: int = 12,
    ) -> Sequence[RetrievedChunk]: ...


class DocumentStore(Protocol):
    """A tenant's documents and their embedded chunks (the write side of retrieval).

    Both methods run inside a tenant-scoped transaction, and neither calls a model: the
    ingest service embeds before it writes, so no transaction spans a network call.
    """

    async def stored_fingerprint(
        self, tenant: TenantId, external_ref: str
    ) -> DocumentFingerprint | None: ...

    async def replace_document(
        self, tenant: TenantId, document: DocumentRecord, chunks: Sequence[EmbeddedChunk]
    ) -> UUID:
        """Insert or update the document and replace all of its chunks atomically."""
        ...


class TriageStore(Protocol):
    """Repository port for durable intake (ADR-004), the run lifecycle, and governed metrics.

    Every method except `list_tenant_ids` executes inside a tenant-scoped transaction.
    """

    async def enqueue_triage(
        self,
        tenant: TenantId,
        *,
        idempotency_key: str,
        request_hash: str,
        input_payload: Mapping[str, Any],
    ) -> EnqueueResult: ...

    async def list_tenant_ids(self) -> Sequence[TenantId]: ...

    async def claim_jobs(
        self, tenant: TenantId, *, batch_size: int = 5
    ) -> Sequence[ClaimedJob]: ...

    async def complete_job(
        self, tenant: TenantId, job: ClaimedJob, outcome: RunOutcome
    ) -> None: ...

    async def fail_job(self, tenant: TenantId, job: ClaimedJob, error: str) -> None: ...

    async def requeue_stale(self, tenant: TenantId, *, older_than_seconds: int = 300) -> int: ...

    async def purge_expired_idempotency_keys(self, tenant: TenantId) -> int: ...

    async def get_run(self, tenant: TenantId, run_id: UUID) -> RunView | None: ...

    async def list_recent_runs(self, tenant: TenantId, *, limit: int = 25) -> Sequence[RunView]: ...

    async def run_metric(self, tenant: TenantId, compiled: CompiledMetricQuery) -> float: ...


class TenantKeyRegistry(Protocol):
    """Which webhook key versions each tenant may sign with (ADR-011). No secrets inside."""

    async def get_webhook_keys(self, organization_id: UUID) -> WebhookKeyState | None: ...


class AdvisoryFeed(Protocol):
    """Read-only public vulnerability data for exact package versions (ADR-013).

    Implementations must fail closed: raise AdvisoryFeedUnavailableError rather than return an
    empty lookup when a feed cannot be read, because "no findings" is evidence.
    """

    async def lookup(self, purls: Sequence[str]) -> AdvisoryLookup: ...


class ComplianceRepository(Protocol):
    """Tenant-scoped finding ledger, latest dossier per watchlist, append-only hash log.

    Every method except `list_tenant_ids` executes inside a tenant-scoped transaction.
    """

    async def list_tenant_ids(self) -> Sequence[TenantId]: ...

    async def observe_findings(
        self,
        tenant: TenantId,
        watchlist_id: str,
        observations: Sequence[FindingObservation],
        *,
        now: datetime,
    ) -> Mapping[str, StoredFinding]: ...

    async def save_dossier(
        self,
        tenant: TenantId,
        dossier: StoredDossier,
        *,
        source: WatchlistSource,
        findings_total: int,
        clocks_overdue: int,
    ) -> None:
        """Store an uploaded dossier and what it was compiled from; bumps the revision."""
        ...

    async def save_refreshed_dossier(
        self,
        tenant: TenantId,
        dossier: StoredDossier,
        *,
        revision: int,
        findings_total: int,
        clocks_overdue: int,
    ) -> bool:
        """Store a re-checked dossier only if `revision` is still current. True if stored."""
        ...

    async def refresh_candidates(
        self, tenant: TenantId, *, generated_before: datetime, limit: int
    ) -> Sequence[RefreshCandidate]:
        """Watchlists with a stored source and a dossier older than `generated_before`."""
        ...

    async def watchlist_source(
        self, tenant: TenantId, watchlist_id: str
    ) -> tuple[WatchlistSource, int] | None:
        """One watchlist's stored source and current inputs revision, or None if unknown."""
        ...

    async def latest_dossier(self, tenant: TenantId, watchlist_id: str) -> StoredDossier | None: ...

    async def list_watchlists(self, tenant: TenantId) -> Sequence[WatchlistSummary]: ...

    async def logged_hash(
        self, tenant: TenantId, watchlist_id: str, dossier_sha256: str
    ) -> datetime | None:
        """When this dossier hash was first written to the append-only log, else None."""
        ...
