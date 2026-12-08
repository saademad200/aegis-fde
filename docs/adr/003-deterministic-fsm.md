# ADR-003: Deterministic FSM Orchestration vs. Autonomous Multi-Agent Loops

- **Status:** Accepted
- **Date:** 2026-12-07

## Context
Unbounded ReAct and autonomous multi-agent frameworks frequently enter retry spirals, blow token budgets, and fail enterprise auditability reviews.

## Decision
Model workflow execution as an explicit Finite State Machine (`dict[RunState, frozenset[RunState]]`) inside `WorkflowRun` with hard ceilings (`max_steps=6`, explicit `TokenBudget`, mandatory `ESCALATED` terminal path).

## Alternatives Considered
- **Autonomous Multi-Agent Loops (CrewAI, AutoGen, unbounded ReAct):** Rejected due to nondeterministic latency, opaque failure modes, and high denial-of-wallet risk.

## Tradeoffs
- **Pros:** O(1) transition validation, 100% unit-testable state machine, predictable SLA and dollar ceilings, crisp audit trail.
- **Cons:** Less suited to open-ended exploratory research. Mitigated by scoped bounded tool calls within explicit states.

## Exit Strategy
Introduce a bounded sub-planner only for enterprise workflows requiring dynamic multi-hop SQL/API discovery, still wrapped by per-run dollar and step caps.
