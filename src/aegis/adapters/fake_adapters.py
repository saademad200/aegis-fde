"""Deterministic, zero-cost adapters for CI, evals, and local development without services."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Final
from uuid import UUID, uuid4

from aegis.domain.errors import IdempotencyConflictError
from aegis.domain.models import (
    EMBEDDING_DIM,
    ClaimedJob,
    EnqueueResult,
    LLMResult,
    RetrievedChunk,
    RunOutcome,
    RunState,
    RunView,
    TenantId,
    TokenBudget,
)
from aegis.semantic.compiler import CompiledMetricQuery, evaluate_metric_in_memory
from aegis.semantic.registry import MetricRole, SemanticModelCatalog

_TOKEN = re.compile(r"[a-z0-9][a-z0-9\-]*")
_CHUNK_ID_ATTR = re.compile(r'chunk_id="([0-9a-f\-]{36})"')
FAKE_MODEL_ID: Final = "deterministic-fake"


class HashingFakeEmbedder:
    """Feature-hashing bag-of-words embedder: similar text -> similar unit vectors. Stdlib only."""

    async def embed_query(self, text: str) -> Sequence[float]:
        return hashing_embedding(text)


def hashing_embedding(text: str) -> list[float]:
    vector = [0.0] * EMBEDDING_DIM
    for token in _TOKEN.findall(text.lower()):
        digest = hashlib.sha256(token.encode()).digest()
        bucket = int.from_bytes(digest[:4], "big") % EMBEDDING_DIM
        vector[bucket] += 1.0 if digest[4] & 1 else -1.0
    norm = math.sqrt(sum(v * v for v in vector))
    if norm == 0.0:
        vector[0] = 1.0
        return vector
    return [v / norm for v in vector]


class DeterministicFakeLLM:
    """Valid TriageDecision JSON that cites the first chunk_id it was shown."""

    async def generate_structured(
        self,
        *,
        system_prompt: str,
        untrusted_xml: str,
        budget: TokenBudget,
    ) -> LLMResult:
        _ = (system_prompt, budget)
        match = _CHUNK_ID_ATTR.search(untrusted_xml)
        decision = {
            "summary": "Grounded triage decision generated from tenant citations.",
            "confidence_score": 0.92,
            "recommended_action": "COMPLETED" if match else "ESCALATED",
            "cited_chunk_ids": [match.group(1)] if match else [],
        }
        return LLMResult(
            raw_text=json.dumps(decision),
            input_tokens=len(untrusted_xml) // 4,
            output_tokens=60,
            model_id=FAKE_MODEL_ID,
        )


@dataclass
class ScriptedFakeLLM:
    """Returns a fixed raw response and records every prompt it was sent."""

    raw_text: str
    prompts: list[str] = field(default_factory=list)

    async def generate_structured(
        self,
        *,
        system_prompt: str,
        untrusted_xml: str,
        budget: TokenBudget,
    ) -> LLMResult:
        _ = budget
        self.prompts.append(f"{system_prompt}\n{untrusted_xml}")
        return LLMResult(
            raw_text=self.raw_text,
            input_tokens=len(untrusted_xml) // 4,
            output_tokens=len(self.raw_text) // 4,
            model_id="scripted-fake",
        )


class InMemoryHybridRetriever:
    """Deterministic HybridRetriever adapter for local development and unit tests."""

    def __init__(self, chunks: Sequence[RetrievedChunk] | None = None) -> None:
        self._chunks = (
            list(chunks)
            if chunks is not None
            else [
                RetrievedChunk(
                    chunk_id=uuid4(),
                    document_id=uuid4(),
                    content=(
                        "Enterprise SLA Policy Section 4.2: P1 incidents require 15-minute triage."
                    ),
                    token_count=18,
                    page_number=4,
                    rrf_score=0.032,
                )
            ]
        )

    async def search_rrf(
        self,
        *,
        tenant_id: TenantId,
        query: str,
        top_k: int = 12,
    ) -> Sequence[RetrievedChunk]:
        _ = (tenant_id, query)
        return self._chunks[:top_k]


@dataclass
class _Run:
    view: RunView
    tenant: TenantId
    idempotency_key: str
    input_payload: Mapping[str, Any]


@dataclass
class _Job:
    job_id: UUID
    tenant: TenantId
    run_id: UUID
    status: str = "pending"
    attempts: int = 0
    locked_at: datetime | None = None
    last_error: str | None = None


@dataclass
class _Key:
    request_hash: str
    status: int
    body: Mapping[str, Any]
    expires_at: datetime


class InMemoryTriageStore:
    """TriageStore with the same observable semantics as PostgresTriageStore (single process)."""

    def __init__(self, catalog: SemanticModelCatalog, *, max_attempts: int = 5) -> None:
        self._catalog = catalog
        self._max_attempts = max_attempts
        self._tenants: dict[UUID, TenantId] = {}
        self._runs: dict[UUID, _Run] = {}
        self._jobs: dict[UUID, _Job] = {}
        self._keys: dict[tuple[UUID, str], _Key] = {}

    async def enqueue_triage(
        self,
        tenant: TenantId,
        *,
        idempotency_key: str,
        request_hash: str,
        input_payload: Mapping[str, Any],
    ) -> EnqueueResult:
        self._tenants.setdefault(tenant.value, tenant)
        existing = self._keys.get((tenant.value, idempotency_key))
        if existing is not None:
            if not hmac.compare_digest(existing.request_hash, request_hash):
                raise IdempotencyConflictError(
                    "Idempotency key was reused with a different request body"
                )
            return EnqueueResult(
                run_id=UUID(str(existing.body["run_id"])),
                replayed=True,
                status_code=existing.status,
                body=existing.body,
            )
        run_id = uuid4()
        body = {"run_id": str(run_id), "state": RunState.RECEIVED.value}
        now = datetime.now(UTC)
        self._keys[(tenant.value, idempotency_key)] = _Key(
            request_hash, 202, body, now + timedelta(hours=24)
        )
        self._runs[run_id] = _Run(
            view=RunView(run_id, RunState.RECEIVED, None, None, 0, None, now),
            tenant=tenant,
            idempotency_key=idempotency_key,
            input_payload=dict(input_payload),
        )
        job_id = uuid4()
        self._jobs[job_id] = _Job(job_id=job_id, tenant=tenant, run_id=run_id)
        return EnqueueResult(run_id=run_id, replayed=False, status_code=202, body=body)

    async def list_tenant_ids(self) -> Sequence[TenantId]:
        return sorted(self._tenants.values(), key=lambda t: t.value)

    async def claim_jobs(self, tenant: TenantId, *, batch_size: int = 5) -> Sequence[ClaimedJob]:
        claimed: list[ClaimedJob] = []
        for job in self._jobs.values():
            if len(claimed) >= batch_size:
                break
            if job.tenant != tenant or job.status != "pending":
                continue
            job.status, job.attempts, job.locked_at = (
                "processing",
                job.attempts + 1,
                datetime.now(UTC),
            )
            claimed.append(
                ClaimedJob(
                    job.job_id, job.run_id, job.attempts, self._runs[job.run_id].input_payload
                )
            )
        return claimed

    async def complete_job(self, tenant: TenantId, job: ClaimedJob, outcome: RunOutcome) -> None:
        run = self._runs[job.run_id]
        if run.tenant != tenant:
            raise PermissionError("cross-tenant completion")
        run.view = replace(
            run.view,
            state=outcome.state,
            confidence_score=outcome.confidence,
            latency_ms=outcome.latency_ms,
            total_tokens=outcome.total_tokens,
            structured_output=outcome.structured_output(),
        )
        stored = self._jobs[job.job_id]
        stored.status, stored.locked_at = "done", None

    async def fail_job(self, tenant: TenantId, job: ClaimedJob, error: str) -> None:
        stored = self._jobs[job.job_id]
        stored.last_error, stored.locked_at = error[:500], None
        if job.attempts >= self._max_attempts:
            stored.status = "dead"
            run = self._runs[job.run_id]
            run.view = replace(run.view, state=RunState.FAILED)
        else:
            stored.status = "pending"

    async def requeue_stale(self, tenant: TenantId, *, older_than_seconds: int = 300) -> int:
        cutoff = datetime.now(UTC) - timedelta(seconds=older_than_seconds)
        count = 0
        for job in self._jobs.values():
            if (
                job.tenant == tenant
                and job.status == "processing"
                and job.locked_at
                and job.locked_at < cutoff
            ):
                job.status, job.locked_at = "pending", None
                count += 1
        return count

    async def purge_expired_idempotency_keys(self, tenant: TenantId) -> int:
        now = datetime.now(UTC)
        expired = [k for k, v in self._keys.items() if k[0] == tenant.value and v.expires_at < now]
        for key in expired:
            del self._keys[key]
        return len(expired)

    async def get_run(self, tenant: TenantId, run_id: UUID) -> RunView | None:
        run = self._runs.get(run_id)
        return run.view if run is not None and run.tenant == tenant else None

    async def list_recent_runs(self, tenant: TenantId, *, limit: int = 25) -> Sequence[RunView]:
        views = [r.view for r in self._runs.values() if r.tenant == tenant]
        return sorted(views, key=lambda v: v.created_at, reverse=True)[:limit]

    async def run_metric(self, tenant: TenantId, compiled: CompiledMetricQuery) -> float:
        rows = [
            {
                "organization_id": str(r.tenant.value),
                "id": str(r.view.run_id),
                "state": r.view.state.value,
                "confidence_score": r.view.confidence_score,
                "latency_ms": r.view.latency_ms,
            }
            for r in self._runs.values()
            if r.tenant == tenant
        ]
        return evaluate_metric_in_memory(
            self._catalog, compiled.metric_name, rows, str(tenant.value), MetricRole.ANALYST
        )

    def seed_view(self, tenant: TenantId, view: RunView) -> None:
        """Test/demo helper: insert an already-completed run."""
        self._tenants.setdefault(tenant.value, tenant)
        self._runs[view.run_id] = _Run(
            view=view, tenant=tenant, idempotency_key=str(view.run_id), input_payload={}
        )
