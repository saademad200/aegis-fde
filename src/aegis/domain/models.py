from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from uuid import UUID

from aegis.domain.errors import IllegalTransitionError, StepBudgetExceededError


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
