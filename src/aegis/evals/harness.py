"""Runs eval cases through the production TriageWorkflow (same code path as the worker)."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from uuid import uuid5

import yaml

from aegis.adapters.fake_adapters import InMemoryHybridRetriever, ScriptedFakeLLM
from aegis.agents.triage_workflow import TriageWorkflow
from aegis.domain.models import LLMResult, TenantId, TokenBudget, WorkflowRun
from aegis.evals.scorecard import EVAL_NAMESPACE, CaseResult, EvalCase, EvalSuite
from aegis.ports.interfaces import LLMProvider

EVAL_TENANT = TenantId(uuid5(EVAL_NAMESPACE, "eval-tenant"))


def load_eval_suite(path: Path) -> EvalSuite:
    return EvalSuite.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


@dataclass
class RecordingLLM:
    """Decorator over any LLMProvider that records exactly what was sent to the model."""

    inner: LLMProvider
    prompts: list[str] = field(default_factory=list)

    async def generate_structured(
        self, *, system_prompt: str, untrusted_xml: str, budget: TokenBudget
    ) -> LLMResult:
        self.prompts.append(f"{system_prompt}\n{untrusted_xml}")
        return await self.inner.generate_structured(
            system_prompt=system_prompt, untrusted_xml=untrusted_xml, budget=budget
        )


async def run_case(
    case: EvalCase,
    *,
    grounding_min_confidence: float,
    llm: LLMProvider | None = None,
) -> CaseResult:
    recorder = RecordingLLM(llm or ScriptedFakeLLM(case.llm_raw_response))
    workflow = TriageWorkflow(
        InMemoryHybridRetriever(case.retrieved_chunks()),
        recorder,
        grounding_min_confidence=grounding_min_confidence,
        model_id="eval",
    )
    run = WorkflowRun(run_id=uuid5(EVAL_NAMESPACE, f"run-{case.id}"), tenant_id=EVAL_TENANT)
    started = time.perf_counter()
    outcome = await workflow.execute(run, case.query)
    latency_ms = (time.perf_counter() - started) * 1000.0

    event = outcome.ledger_events[-1]
    llm_called = bool(recorder.prompts)
    schema_valid = None if not llm_called else event.event_type != "schema_invalid"
    grounded = (
        bool(event.payload_snapshot.get("grounded")) if event.event_type == "evaluated" else None
    )
    payload = (case.injected_payload or "").lower()
    reached = bool(payload) and any(payload in prompt.lower() for prompt in recorder.prompts)
    return CaseResult(
        case_id=case.id,
        category=case.category,
        expected_state=case.expected_state,
        state=outcome.state,
        llm_called=llm_called,
        schema_valid=schema_valid,
        grounded=grounded,
        payload_reached_llm=reached,
        latency_ms=latency_ms,
    )
