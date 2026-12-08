# ADR-007: Protocol Selection Architecture (REST/gRPC vs. MCP vs. A2A v1.0)

- **Status:** Accepted
- **Date:** 2026-12-07

## Context
Enterprise AI integration failures frequently stem from forcing all traffic through a single protocol: exposing high-consequence mutations over raw MCP creates prompt-injection blast radiuses, while dumping dozens of tool schemas into context windows drives severe token overhead.

## Decision
Enforce a strict three-layer protocol separation across `Aegis-FDE`:
1. **REST (FastAPI HTTP/JSON) & gRPC:** High-volume ingestion, webhook intake, deterministic state queries, and ALL consequential write mutations (gated by HMAC auth, idempotency keys, and explicit human approval tokens). Zero LLM schema token tax.
2. **MCP (Model Context Protocol):** Vertical agent-to-tool **read-only** context retrieval (governed semantic KPI queries and RLS-scoped chunk retrieval). Every MCP response is treated as untrusted external data and wrapped in randomized `<untrusted_data nonce="...">` tags.
3. **A2A v1.0 (Agent-to-Agent Protocol):** Horizontal cross-boundary delegation to external specialized agents (e.g., Legal or Billing compliance agents) using **Signed Agent Cards** and async task lifecycles (`TASK_STATE_INPUT_REQUIRED`, `COMPLETED`, `FAILED`). Card signing scheme: [ADR-012](012-ed25519-agent-cards.md).

## Alternatives Considered
- **MCP-for-everything (including writes and agent delegation):** Rejected due to excessive token overhead, weak cross-org trust semantics, and prompt-injection write risk.
- **REST-only without MCP/A2A:** Rejected because enterprise buyers increasingly expect standardized read-only tool discovery (MCP) and signed cross-team agent handoffs (A2A).

## Exit Strategy
Keep core business logic inside `domain/` and `semantic/`; protocol adapters in `protocols/` remain thin replaceable shells.
