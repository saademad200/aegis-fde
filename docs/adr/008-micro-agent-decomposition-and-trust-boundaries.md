# ADR-008: Micro-Agent Decomposition (<10 Tools & Topics) and Trust Boundaries

- **Status:** Accepted
- **Date:** 2026-12-07

## Context
Monolithic general-purpose agents loaded with 20 to 50 tools suffer steep tool-selection accuracy degradation, bloated input prompt costs, and over-privileged credential blast radiuses.

## Decision
Decompose `Aegis-FDE` into three focused micro-agents, each declared via an immutable `AgentManifest` verified automatically by `tests/architecture/test_micro_agent_boundaries.py`:
1. **`metric_analyst_agent` (4 tools, 3 topics):** Read-only access to the YAML semantic layer (`list_governed_metrics`, `compile_metric_query`, `run_governed_metric`, `explain_metric_lineage`).
2. **`document_triage_agent` (4 tools, 4 topics):** Read-only hybrid RAG and injection screening (`search_chunks_rrf`, `fetch_citation_span`, `classify_incident_topic`, `flag_prompt_injection`).
3. **`action_escalation_agent` (3 tools, 3 topics):** Drafts structured REST mutations, requests human approval tokens, or delegates via signed A2A tasks (`draft_rest_mutation`, `request_human_approval`, `delegate_a2a_task`). Cannot commit writes autonomously.

## CI Invariants
Build fails immediately if any agent exceeds 9 tools, exceeds 9 allowed topics, or pairs an MCP read-only scope with direct unapproved write permissions.

## Exit Strategy
Add new domain capabilities by creating a new bounded micro-agent with its own manifest rather than expanding an existing agent past 9 tools.
