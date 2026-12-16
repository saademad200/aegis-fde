from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, Final, Literal
from uuid import UUID

from aegis.domain.errors import IllegalTransitionError, StepBudgetExceededError

# Matches `halfvec(768)` in migrations/001_initial_schema.sql (ADR-002).
EMBEDDING_DIM: Final = 768


class RunState(StrEnum):
    RECEIVED = "RECEIVED"
    GUARDRAIL_CHECKED = "GUARDRAIL_CHECKED"
    RETRIEVED = "RETRIEVED"
    SYNTHESIZED = "SYNTHESIZED"
    EVALUATED = "EVALUATED"
    ESCALATED = "ESCALATED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


TRANSITIONS: dict[RunState, frozenset[RunState]] = {
    RunState.RECEIVED: frozenset({RunState.GUARDRAIL_CHECKED, RunState.FAILED}),
    RunState.GUARDRAIL_CHECKED: frozenset(
        {RunState.RETRIEVED, RunState.ESCALATED, RunState.FAILED}
    ),
    RunState.RETRIEVED: frozenset({RunState.SYNTHESIZED, RunState.ESCALATED, RunState.FAILED}),
    RunState.SYNTHESIZED: frozenset({RunState.EVALUATED, RunState.FAILED}),
    RunState.EVALUATED: frozenset({RunState.COMPLETED, RunState.ESCALATED, RunState.FAILED}),
    RunState.ESCALATED: frozenset(),
    RunState.COMPLETED: frozenset(),
    RunState.FAILED: frozenset(),
}


@dataclass(frozen=True, slots=True)
class TenantId:
    value: UUID


@dataclass(frozen=True, slots=True)
class TokenBudget:
    max_input_tokens: int
    max_output_tokens: int

    def __post_init__(self) -> None:
        if self.max_input_tokens <= 0 or self.max_output_tokens <= 0:
            raise ValueError("Token budget bounds must be strictly positive")


@dataclass(frozen=True, slots=True)
class RetrievedChunk:
    chunk_id: UUID
    document_id: UUID
    content: str
    token_count: int
    page_number: int | None
    rrf_score: float
    document_title: str | None = None
    chunk_index: int | None = None


EXCERPT_CHARS: Final = 280


@dataclass(frozen=True, slots=True)
class CitedSource:
    """What a run cited, copied into the run record so it outlives a re-ingested document."""

    chunk_id: UUID
    document_id: UUID
    document_title: str | None
    chunk_index: int | None
    page_number: int | None
    excerpt: str

    @classmethod
    def from_chunk(cls, chunk: RetrievedChunk) -> CitedSource:
        return cls(
            chunk_id=chunk.chunk_id,
            document_id=chunk.document_id,
            document_title=chunk.document_title,
            chunk_index=chunk.chunk_index,
            page_number=chunk.page_number,
            excerpt=excerpt(chunk.content),
        )

    def as_json(self) -> dict[str, Any]:
        return {
            "chunk_id": str(self.chunk_id),
            "document_id": str(self.document_id),
            "document_title": self.document_title,
            "chunk_index": self.chunk_index,
            "page_number": self.page_number,
            "excerpt": self.excerpt,
        }


def excerpt(text: str, limit: int = EXCERPT_CHARS) -> str:
    """Whitespace-collapsed prefix of `text`, at most `limit` characters, marked when cut."""
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 1].rstrip() + "\u2026"

    def __post_init__(self) -> None:
        if self.token_count <= 0:
            raise ValueError("token_count must be strictly positive")


@dataclass(slots=True)
class WorkflowRun:
    run_id: UUID
    tenant_id: TenantId
    state: RunState = RunState.RECEIVED
    step_count: int = 0
    max_steps: int = 6
    citations: list[RetrievedChunk] = field(default_factory=list)
    confidence_score: float | None = None

    def transition_to(self, target: RunState) -> None:
        if target not in TRANSITIONS[self.state]:
            raise IllegalTransitionError(f"Illegal transition: {self.state} -> {target}")
        if self.step_count >= self.max_steps and target not in {
            RunState.FAILED,
            RunState.ESCALATED,
        }:
            raise StepBudgetExceededError(
                f"Step ceiling ({self.max_steps}) reached; must escalate or fail"
            )
        self.state = target
        self.step_count += 1


@dataclass(frozen=True, slots=True)
class LLMResult:
    """Raw provider output; parsed into a schema exactly once, by the workflow."""

    raw_text: str
    input_tokens: int
    output_tokens: int
    model_id: str


LedgerEventType = Literal[
    "guardrail_escalated", "no_grounding_context", "schema_invalid", "evaluated"
]


@dataclass(frozen=True, slots=True)
class LedgerEvent:
    """One append-only audit_eval_ledger row. Never carries raw chunk text (PII minimisation)."""

    event_type: LedgerEventType
    model_id: str
    prompt_version: str
    citation_grounding_score: float | None
    injection_flags: tuple[str, ...]
    payload_snapshot: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class RunOutcome:
    """Terminal result of one TriageWorkflow execution, persisted atomically by the store."""

    state: RunState
    step_count: int
    decision: Mapping[str, Any] | None
    confidence: float | None
    total_tokens: int
    latency_ms: int
    injection_flags: tuple[str, ...]
    citations: tuple[UUID, ...]
    ledger_events: tuple[LedgerEvent, ...]
    cited_sources: tuple[CitedSource, ...] = ()

    def structured_output(self) -> dict[str, Any]:
        return {
            "decision": dict(self.decision) if self.decision is not None else None,
            "cited_chunk_ids": [str(c) for c in self.citations],
            "citations": [source.as_json() for source in self.cited_sources],
            "injection_flags": list(self.injection_flags),
        }


@dataclass(frozen=True, slots=True)
class EnqueueResult:
    run_id: UUID
    replayed: bool
    status_code: int
    body: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class ClaimedJob:
    job_id: UUID
    run_id: UUID
    attempts: int
    input_payload: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class RunView:
    run_id: UUID
    state: RunState
    confidence_score: float | None
    latency_ms: int | None
    total_tokens: int
    structured_output: Mapping[str, Any] | None
    created_at: datetime
    question: str | None = None


@dataclass(frozen=True, slots=True)
class WebhookKeyState:
    """Which derived webhook key versions a tenant may sign with (ADR-011).

    Holds no secret material: keys are derived from the master key on demand.
    """

    organization_id: UUID
    current_version: int
    previous_version: int | None = None
    previous_expires_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.current_version < 1:
            raise ValueError("current_version must be >= 1")
        if (self.previous_version is None) != (self.previous_expires_at is None):
            raise ValueError("previous_version and previous_expires_at are set together")
        if self.previous_version is not None and self.previous_version >= self.current_version:
            raise ValueError("previous_version must be older than current_version")

    def accepted_versions(self, now: datetime) -> tuple[int, ...]:
        """Current key always; the previous one only inside its rotation grace window."""
        if (
            self.previous_version is not None
            and self.previous_expires_at is not None
            and now < self.previous_expires_at
        ):
            return (self.current_version, self.previous_version)
        return (self.current_version,)
