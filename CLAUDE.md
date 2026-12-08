# CLAUDE.md - Aegis-FDE Engineering Operating Contract

## Mission & Architecture
`aegis-fde` is a $0-upfront, production-grade Python 3.11+ platform built on:
1. Modular Monolith FastAPI architecture (`domain/`, `semantic/`, `agents/`, `protocols/`, `ports/`, `adapters/`, `security/`).
2. Unified PostgreSQL + `pgvector` (`halfvec(768)`) + `tsvector` Hybrid RAG (RRF k=60) with strict multi-tenant RLS (`FORCE ROW LEVEL SECURITY`).
3. Deterministic FSM orchestration (`dict[RunState, frozenset[RunState]]`) with hard step and token budgets.
4. Declarative YAML semantic metric governance (`config/semantic/metrics.yaml`) validated by Pydantic v2 + Kahn's DAG cycle check + golden KPI pytest regression suite.
5. Explicit protocol boundaries: REST/gRPC for high-volume writes/webhooks, read-only MCP for vertical tool context, A2A v1.0 Signed Agent Cards for cross-boundary delegation.
6. Micro-agent decomposition: EVERY agent manifest must stay strictly under 10 tools and 10 topics (enforced in `tests/architecture/`).

## Non-Negotiable Coding Standards
- Python 3.11+ only. Use `uv` for all dependency and command execution (`uv run pytest`, `uv run mypy`, `uv run ruff check .`).
- Enforce `mypy --strict` and `ruff` with zero warnings before claiming any task done.
- Zero magic DI frameworks: wire everything explicitly in `src/aegis/bootstrap.py` using `typing.Protocol`.
- Parse, do not validate: parse raw YAML, JSON, env vars, and LLM outputs once at system boundaries with Pydantic v2 (`extra="forbid"`).
- Security:
  - Always use `hmac.compare_digest` for webhook and A2A signature verification.
  - Wrap all retrieved RAG chunks and webhook payloads inside randomized `<untrusted_data nonce="...">` tags.
  - Never disable RLS or write unparameterized SQL.
  - Never send real customer PII to free-tier LLM APIs; use synthetic fixtures or local Ollama.
  - Never commit `.env`, `.mcp.json`, or raw API tokens.

## Anti-Bloat MCP & Skills Policy (MAX 3 ACTIVE MCPS PER PHASE)
Install `obra/superpowers` skills once (`npx skills add obra/superpowers`).
Keep at most 2 to 3 MCP servers enabled per phase to prevent context bloat:
- **Phase 1 (Spec, ADRs & YAML Schema):** Enable `context7` ONLY. Use `brainstorming` + `writing-plans`.
- **Phase 2 (Postgres Schema, RLS & Semantic SQL):** Enable `context7` + `supabase` (`?read_only=true`). Use `test-driven-development`.
- **Phase 3 (Core Engine, Micro-Agents & Protocols):** Enable `serena` + `context7`. Use `test-driven-development`, `systematic-debugging`, `using-git-worktrees`.
- **Phase 4 (Eval Harness, Security & PR Audit):** Enable `serena` + `github`. Use `requesting-code-review`, `verification-before-completion`.

## Free-Tier Resource Guardrails
- Process RAM ceiling: < 250 MB (never install `torch` or heavy local ML models into the FastAPI web runtime).
- Database budget: < 400 MB (use `halfvec(768)` instead of float32 `vector(1536)`).
- LLM rate ceiling: respect Gemini free-tier RPM via Token Bucket or run local Ollama (`qwen2.5:7b`).
