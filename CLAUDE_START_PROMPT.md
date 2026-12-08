You are acting as a Staff Python AI Systems Architect pairing with me inside this repository (`aegis-fde`).

Read `CLAUDE.md`, `pyproject.toml`, `migrations/001_initial_schema.sql`, `config/semantic/metrics.yaml`, and all 8 ADRs in `docs/adr/` before modifying any code.

### Operating Constraints (Mandatory)
1. **Strict Phase-Gated MCP Hygiene (Anti-Bloat):**
   - For **Phase 1 (Current Phase - Verification & Postgres Adapter Spec)**, use ONLY `context7` (and `obra/superpowers` skills `brainstorming` and `writing-plans`). Do not request or rely on `serena`, `supabase`, or `github` yet.
   - Stop at the end of each phase so I can toggle my MCP servers cleanly per `CLAUDE.md`.
2. **$0-Upfront Free-Tier Envelope:**
   - Keep runtime RAM under 250 MB (never add `torch`, `sentence-transformers`, or heavy local weights to `pyproject.toml`).
   - Database fits under 400 MB on Supabase/Neon Free using `halfvec(768)` + HNSW (`m=16, ef_construction=64`) + GIN `tsvector`.
   - Never send real PII to free-tier Gemini keys; use synthetic enterprise fixtures and local Ollama (`qwen2.5:7b`) for development.
3. **Architecture & Security Invariants:**
   - Preserve all 8 ADRs, including REST/gRPC vs. read-only MCP vs. signed A2A v1.0 boundaries (`ADR-007`) and `<10` tools and `<10` topics per micro-agent (`ADR-008`).
   - Enforce `mypy --strict`, `ruff check src tests`, and `pytest -v` with zero failures before reporting any task complete.
   - Every DB query must run inside a transaction setting `SELECT set_config('app.current_org_id', %s, true)` to satisfy PostgreSQL `FORCE ROW LEVEL SECURITY`.

### Immediate Phase 1 Execution Plan
1. Run `uv run ruff check src tests`, `uv run mypy src`, and `uv run pytest -v` to confirm the baseline scaffold passes 100%.
2. Use `context7` to verify the exact current async APIs for `psycopg3` (`AsyncConnectionPool`), `pgvector.psycopg.register_vector_async`, and FastAPI lifespan context managers.
3. Produce a concise implementation plan (`docs/plans/phase2-postgres-and-evals.md`) using `obra/superpowers` `writing-plans` covering:
   - `src/aegis/adapters/postgres_store.py`: Async `psycopg3` pool implementing `HybridRetriever` (HNSW `halfvec` + `tsvector` + RRF `k=60`), transactional `outbox_jobs` claiming via `FOR UPDATE SKIP LOCKED`, `idempotency_keys` enforcement, append-only `audit_eval_ledger` writer, and RLS `set_config` transaction helper.
   - `src/aegis/adapters/gemini_adapter.py`: `httpx` Gemini Developer API adapter with `SimpleCircuitBreaker`, full-jitter `tenacity` retries, and `TenantTokenBucket` RPM pacing.
   - `tests/evals/test_eval_harness.py`: 25 synthetic enterprise triage + prompt-injection + citation-grounding regression test cases outputting a JSON scorecard (`grounding_rate`, `injection_block_rate`, `schema_validity_rate`, `p95_latency_ms`).
   - Minimal Jinja2 + HTMX ops and eval dashboard mounted on FastAPI (`/console`) under 50 KB total payload.
4. Present the plan and ask for my approval before we toggle into Phase 2 (`context7` + `supabase?read_only=true`).
