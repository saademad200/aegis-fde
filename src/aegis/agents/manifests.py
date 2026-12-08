from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class ProtocolSurface(StrEnum):
    MCP_READONLY = "mcp_readonly"
    REST_APPROVAL_GATED = "rest_approval_gated"
    A2A_DELEGATION = "a2a_delegation"


@dataclass(frozen=True, slots=True)
class AgentManifest:
    agent_id: str
    purpose: str
    protocol: ProtocolSurface
    tools: tuple[str, ...]
    allowed_topics: tuple[str, ...]
    can_mutate_state: bool = False
    requires_human_approval_for_writes: bool = True


METRIC_ANALYST_AGENT = AgentManifest(
    agent_id="metric_analyst_agent",
    purpose="Queries declarative YAML semantic metrics without raw SQL or write access.",
    protocol=ProtocolSurface.MCP_READONLY,
    tools=(
        "list_governed_metrics",
        "compile_metric_query",
        "run_governed_metric",
        "explain_metric_lineage",
    ),
    allowed_topics=("sla_metrics", "grounding_kpis", "latency_telemetry"),
    can_mutate_state=False,
)

DOCUMENT_TRIAGE_AGENT = AgentManifest(
    agent_id="document_triage_agent",
    purpose="Executes tenant-scoped Hybrid RAG (RRF k=60) and indirect injection screening.",
    protocol=ProtocolSurface.MCP_READONLY,
    tools=(
        "search_chunks_rrf",
        "fetch_citation_span",
        "classify_incident_topic",
        "flag_prompt_injection",
    ),
    allowed_topics=("incident_triage", "contract_clauses", "support_runbooks", "policy_citations"),
    can_mutate_state=False,
)

ACTION_ESCALATION_AGENT = AgentManifest(
    agent_id="action_escalation_agent",
    purpose="Drafts approval-gated REST mutations and signed A2A v1.0 cross-org delegations.",
    protocol=ProtocolSurface.REST_APPROVAL_GATED,
    tools=(
        "draft_rest_mutation",
        "request_human_approval",
        "delegate_a2a_task",
    ),
    allowed_topics=("human_escalation", "approval_requests", "external_agent_handoff"),
    can_mutate_state=False,
    requires_human_approval_for_writes=True,
)

ALL_MICRO_AGENTS: tuple[AgentManifest, ...] = (
    METRIC_ANALYST_AGENT,
    DOCUMENT_TRIAGE_AGENT,
    ACTION_ESCALATION_AGENT,
)
