# Postgres Adapter, Gemini Adapter, Eval Harness & Console — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the in-memory scaffold with a durable, RLS-enforced PostgreSQL runtime, a paced Gemini adapter, a grounded triage workflow, a 25-case regression eval scorecard, and a sub-50 KB ops console. All of it stays at $0.

**Architecture:** A single `psycopg3` `AsyncConnectionPool`, owned by the FastAPI lifespan, backs every adapter. Every statement runs inside `tenant_transaction()`, which first sets `app.current_org_id`. Triage intake becomes durable: an idempotency key, a workflow run and an outbox job are written in one transaction (ADR-004). An in-process worker claims jobs with `FOR UPDATE SKIP LOCKED` and runs a `TriageWorkflow` that only ever sees nonce-wrapped chunks. The same workflow is exercised by the eval harness, using scripted fakes.

**Tech Stack:** Python 3.11+, FastAPI 0.165 / Starlette 1.10, psycopg 3.3.9 + psycopg-pool 3.3.3, pgvector-python 0.5.1, Postgres 17 + pgvector ≥ 0.8.0, httpx 0.29, tenacity 9.2, Pydantic 2.14, Jinja2 3.1 + htmx 2.x (vendored).

**Spec:** `CLAUDE.md`, `CLAUDE_START_PROMPT.md` (Phase 1 step 3), `docs/adr/001`–`008`, `migrations/001_initial_schema.sql`, `config/semantic/metrics.yaml`.

---

## Phase 1 verification record (2026-12-08)

**Baseline.** Before: `ruff` failed with 17 errors (11 × E501, 4 × S105, 2 × S608), `mypy --strict` was clean, and pytest passed 19/19. Fixed in place, with originals backed up to the session scratchpad:

- wrapped the long lines;
- added `per-file-ignores` for S105/S106 in `tests/**`;
- added justified `# noqa: S105` to the two dev-default secrets (production guard → Task 1);
- added justified `# noqa: S608` to the two compiler f-strings (identifiers are Pydantic-regex-validated and values are bound);
- set `asyncio_default_fixture_loop_scope = "function"`.

After: **ruff clean, mypy clean, 19/19 passed, no warnings.**

**API verification.** context7 was not connected this session, so the APIs were verified against the **installed package source** in `.venv`. For pinned versions that is authoritative.

| Fact | Source | Consequence |
|---|---|---|
| `AsyncConnectionPool(conninfo, *, kwargs, min_size, max_size, open, configure, check, ...)`; opening in the constructor emits `RuntimeWarning` (deprecated) | `psycopg_pool/pool_async.py:49,167` | Use `open=False` and `await pool.open(wait=True)` in the lifespan |
| A `configure` callback that leaves the connection non-IDLE gets it **discarded** | `pool_async.py:711-717` | `register_vector_async` runs `TypeInfo.fetch` (opens a transaction), so `configure` must `await conn.commit()` |
| `pool.connection()` wraps `async with conn:` (commit on success, rollback on error) | `pool_async.py:208-226` | `tenant_transaction` = `pool.connection()` + `conn.transaction()` |
| `register_vector_async(conn)` registers vector, bit, **halfvec** and sparsevec, resolving unqualified type names | `pgvector/psycopg/register.py` | The `search_path` must include the schema where pgvector lives (Supabase: `extensions`) |
| `HalfVector(list[float])` uses `array('H')` + `struct`, **no numpy** | `pgvector/halfvec.py:15-21` | No numpy dependency; RAM envelope intact |
| FastAPI `lifespan=` is supported and `on_event` is **deprecated** | `fastapi/applications.py:552,5014` | Lifespan only |
| Starlette `TemplateResponse(request, name, context)` takes request first; Jinja autoescape is on for `.html` | `starlette/templating.py:95,117` | Use the new call signature; LLM text is escaped by default |
| `TestClient` runs the lifespan only as a context manager | `starlette/testclient.py:557-604` | API tests use `with TestClient(app) as client:` |

**Still unverified** (check at the start of the owning task):

- Gemini REST request/response shape, current free-tier model ids and RPM → context7, Task 5 Step 0.
- pgvector extension version and schema, role attributes, and pooler mode on Supabase → supabase MCP (read-only), Task 1 Step 0.
- htmx current version and size → Task 8 Step 0.

## Decisions to approve before Phase 2

| # | Decision | Recommendation | Why |
|---|---|---|---|
| D1 | How the worker claims outbox jobs across tenants under `FORCE ROW LEVEL SECURITY` | **Per-tenant round-robin:** `list_tenant_ids()` then one `tenant_transaction` per tenant | No new role or cross-tenant policy. Every outbox statement is RLS-scoped. O(T) polls are trivial at free-tier tenant counts. Exit: a permissive `TO aegis_worker` policy on `outbox_jobs` once there are more than ~50 tenants. |
| D2 | Contract for `POST /api/v1/triage` | **Async:** `202 {run_id, state}` plus `GET /api/v1/runs/{run_id}` | ADR-004 needs the job persisted in the same transaction as the run. A synchronous LLM call inside the request defeats the outbox. |
| D3 | Embedding model | **Ollama `nomic-embed-text`** (768-d native) for development; **Gemini embeddings @ `outputDimensionality=768`** for the hosted demo. One model per corpus, recorded in `documents.metadata.embedding_model`. | Matches `halfvec(768)`. Vectors from different models are not comparable. |
| D4 | Unused `sqlalchemy[asyncio]` dependency | **Remove** | Never imported. Saves RAM and install time. Raw psycopg3 is the only data path. |
| D5 | Where the worker runs | **asyncio task inside the FastAPI lifespan**, gated by `AEGIS_WORKER_ENABLED` | Render Free has no free background workers. Single process per ADR-001. |
| D6 | Supabase connection endpoint | **Session pooler (port 5432)**, `max_size ≤ 4`, `prepare_threshold=None` | The direct connection is IPv6-only on Free, and the transaction pooler (6543) drops session state. `prepare_threshold=None` keeps Neon's PgBouncer endpoint working too. |

## Global Constraints

- Python ≥ 3.11. Every command runs through `uv run`.
- Each task's gate: `uv run ruff check src tests`, `uv run mypy src` (strict) and `uv run pytest -v`, with zero failures and zero warnings.
- Runtime RAM < 250 MB: no `torch`, `sentence-transformers`, numpy or local weights in `pyproject.toml`.
- Database < 400 MB: `halfvec(768)`, HNSW `m = 16, ef_construction = 64`, GIN on `content_tsv`.
- Every DB statement runs in a transaction whose first statement is `SELECT set_config('app.current_org_id', %s, true)`. **Sole documented exception:** `list_tenant_ids()` reads `organizations`, which has no tenant column and no RLS.
- Never disable RLS. Never interpolate values into SQL. Identifiers come only from the Pydantic-validated semantic catalog.
- Parse once at boundaries with Pydantic v2 `extra="forbid"`: request bodies, LLM output, Gemini/Ollama responses, eval cases, scorecard.
- Use `hmac.compare_digest` for every secret comparison: webhook, A2A and console token.
- Every retrieved chunk and webhook payload reaches an LLM only inside a nonce-tagged `<untrusted_data>` element.
- No real PII to Gemini. The Gemini provider refuses to start unless `AEGIS_GEMINI_SYNTHETIC_DATA_ONLY=true`. Development uses Ollama `qwen2.5:7b`.
- Never hold a DB transaction open across a network call (LLM or embedding).
- ADR-008: no manifest gains a tool or topic in this plan; all manifests stay ≤ 9.
- Wire everything explicitly in `src/aegis/bootstrap.py`. Never commit `.env`, `.mcp.json` or tokens.

## Review Focus

1. **A pooled connection is reused without `set_config`.** After a transaction-local `set_config`, the GUC becomes `''`, and `''::uuid` makes every query a 500. Expected: zero rows, no error. Test in Task 1.
2. **The app connects as a superuser or `BYPASSRLS` role** (for example Supabase `postgres`). RLS is then silently off and every test still passes. Expected: startup refuses. Test in Task 2.
3. **A small tenant shares an HNSW index with a large one.** RLS post-filters the default ef_search=40 candidates, so the small tenant gets zero dense hits. Expected: hits are returned via `hnsw.iterative_scan`. Test in Task 3.
4. **The worker crashes mid-job.** The row stays `processing` forever and `uq_outbox_active_run` blocks re-enqueue. Expected: it is requeued after 300 s. Test in Task 4.
5. **The same idempotency key is replayed with a different body, or concurrently.** Expected: 422 for a different body; exactly one run for concurrent replays. Test in Task 4.

---

## File Structure

| Path | Change | Responsibility |
|---|---|---|
| `compose.yaml` | Create | Local `pgvector/pgvector` Postgres 17 for integration tests (port 54329) |
| `migrations/002_rls_hardening.sql` | Create | NULL-safe policies, TRUNCATE guard, `aegis_app` role and grants, Supabase `anon`/`authenticated` revokes |
| `src/aegis/config.py` | Modify | New settings and fail-fast production/Gemini guards |
| `src/aegis/domain/models.py` | Modify | `EMBEDDING_DIM`, `RunOutcome`, `LedgerEvent`, `ClaimedJob`, `EnqueueResult`, `RunView`, `LLMResult` |
| `src/aegis/domain/errors.py` | Modify | `IdempotencyConflictError`, `InsecureDatabaseRoleError`, `EmbeddingDimensionError`, `ProviderTransientError`, `CircuitOpenError`, `ConfigurationError` |
| `src/aegis/ports/interfaces.py` | Modify | `EmbeddingProvider`, `TriageStore`; `LLMProvider` returns `LLMResult` |
| `src/aegis/adapters/postgres_store.py` | Create | Pool, `tenant_transaction`, guards, `PostgresHybridRetriever`, `PostgresTriageStore` |
| `src/aegis/adapters/resilience.py` | Create | `SimpleCircuitBreaker` (moved), retry policy, `pace()` |
| `src/aegis/adapters/gemini_adapter.py` | Create | `GeminiLLMAdapter`, `GeminiEmbeddingAdapter` |
| `src/aegis/adapters/gemini_ollama.py` | Modify | Shared client, returns `LLMResult`; add `OllamaEmbeddingAdapter` |
| `src/aegis/adapters/fake_adapters.py` | Modify | `HashingFakeEmbedder`, `ScriptedFakeLLM`, `InMemoryTriageStore` |
| `src/aegis/security/guardrails.py` | Modify | Attributes on the wrapper; case-insensitive breakout-tag strip |
| `src/aegis/agents/triage_workflow.py` | Create | `TriageDecision`, grounded prompt, FSM-driven `TriageWorkflow` |
| `src/aegis/evals/scorecard.py` | Create | `EvalCase`, `Scorecard`, `compute_scorecard`, `p95_nearest_rank` (pure, mypy-covered) |
| `src/aegis/worker.py` | Create | `run_worker_once`, `run_worker_forever` |
| `src/aegis/bootstrap.py` | Modify | `open_runtime()` async context manager replaces `build_container()` |
| `src/aegis/protocols/rest_api.py` | Modify | Lifespan, verify-then-parse intake, `GET /runs/{id}` |
| `src/aegis/protocols/console.py` + `templates/console/*.html` + `static/` | Create | `/console` router, HTMX partials, vendored htmx, CSS |
| `tests/integration/` | Create | Postgres-backed tests (marker `integration`) |
| `tests/evals/` | Create | `cases.yaml` (25), `golden_scorecard.json`, `test_eval_harness.py` |
| `.github/workflows/ci.yml` | Modify | `integration` job with a pgvector service container |

---

## Phase 2 — MCP: `context7` + `supabase?read_only=true` · skill: `test-driven-development`

### Task 0: Version control and integration harness

**Files:** Create `compose.yaml`, `tests/integration/conftest.py`. Modify `pyproject.toml`, `.gitignore`, `.github/workflows/ci.yml`.

**Interfaces:**
- Produces the session fixture `admin_dsn: str`: superuser, on a fresh database with every `migrations/*.sql` applied in order. Also `seed_orgs() -> tuple[UUID, UUID]` (alpha, beta), inserted as admin.
- Produces: pytest markers `integration` and `live_llm`. Integration items skip unless `AEGIS_TEST_ADMIN_DATABASE_URL` is set.

- [ ] **Step 1:** `git init`. Add `artifacts/` to `.gitignore`. Initial commit of the green baseline, confirming `.env` is ignored with `git status --ignored`.
- [ ] **Step 2:** In `compose.yaml`, pin the newest `pgvector/pgvector:0.8.x-pg17` tag (≥ 0.8.0 is required for iterative scan), map port `54329:5432`, use local-only credentials `postgres/postgres`.
- [ ] **Step 3:** In `conftest.py`:
  - create `aegis_test_<hex8>`;
  - create `anon` and `authenticated` NOLOGIN roles first, to emulate Supabase;
  - apply migrations as admin;
  - drop the database at session end.
  
  Register the markers in `[tool.pytest.ini_options] markers`.
- [ ] **Step 4:** Add an `integration` CI job: `services.postgres` uses the same image, `AEGIS_TEST_ADMIN_DATABASE_URL` is set, and it runs `uv run pytest -m integration -v`.
- [ ] **Step 5:** `docker compose up -d && AEGIS_TEST_ADMIN_DATABASE_URL=postgresql://postgres:postgres@localhost:54329/postgres uv run pytest -v`. Expected: 19 passed, 0 failed. Commit `chore: add git, local pgvector harness, integration CI job`.

### Task 1: Settings guards and migration 002 (RLS hardening)

**Files:** Create `migrations/002_rls_hardening.sql`, `tests/integration/test_rls_hardening.py`, `tests/unit/test_config.py`. Modify `src/aegis/config.py`, `tests/integration/conftest.py`, `pyproject.toml` (drop `sqlalchemy[asyncio]`, D4).

**Interfaces:**
- Produces the session fixture `app_dsn: str` in `tests/integration/conftest.py`. After migrations it runs `CREATE ROLE aegis_app_test LOGIN PASSWORD 'aegis_app_test' IN ROLE aegis_app` (NOBYPASSRLS by default). Every later integration test connects through it.
- Produces these `Settings` fields:
  - `storage_backend: Literal["memory","postgres"] = "memory"`
  - `db_pool_min_size: int = 1`
  - `db_pool_max_size: int = Field(4, le=10)`
  - `embedding_provider: Literal["fake","ollama","gemini"] = "fake"`
  - `ollama_embed_model = "nomic-embed-text"`
  - `gemini_model`, `gemini_embed_model` (defaults confirmed in Task 5 Step 0)
  - `gemini_synthetic_data_only: bool = False`
  - `worker_enabled: bool = False`
  - `console_token: str = ""`
  - `eval_scorecard_path: Path = Path("artifacts/eval_scorecard.json")`
- Produces an `after` model validator that raises `ValueError`:
  - (a) when `env == "production"` and either secret equals its dev default or is shorter than 32 characters;
  - (b) when any provider is `"gemini"` without `gemini_synthetic_data_only` and a non-empty `gemini_api_key`.

- [ ] **Step 0 (supabase MCP, read-only):** Record in the plan's verification table:
  - `SELECT extversion, extnamespace::regnamespace FROM pg_extension WHERE extname='vector'`
  - `SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname IN ('postgres','anon','authenticated','service_role')`
  - `SELECT pg_size_pretty(pg_database_size(current_database()))`
  - whether 001 is applied.
- [ ] **Step 1: Write failing tests.**

```python
# tests/unit/test_config.py
def test_production_rejects_dev_default_secrets() -> None:
    with pytest.raises(ValidationError, match="production"):
        Settings(_env_file=None, env="production")

def test_gemini_requires_synthetic_data_acknowledgement() -> None:
    with pytest.raises(ValidationError, match="synthetic"):
        Settings(_env_file=None, llm_provider="gemini", gemini_api_key="k")

# tests/integration/test_rls_hardening.py
async def test_reused_connection_without_tenant_returns_zero_rows(app_dsn) -> None: ...
    # tx1: set_config(alpha) + insert run; tx2 on the SAME connection, no set_config:
    # SELECT count(*) FROM workflow_runs == 0 and no exception        (Review Focus 1)
async def test_with_check_blocks_cross_tenant_insert(app_dsn) -> None: ...
    # tenant=alpha, INSERT workflow_runs(organization_id=beta) raises InsufficientPrivilege
async def test_ledger_rejects_update_delete_truncate(admin_dsn) -> None: ...
    # each raises with "append-only" (admin bypasses grants, so the trigger is proven)
async def test_supabase_api_roles_have_no_table_privileges(admin_dsn) -> None: ...
    # has_table_privilege('anon', t, 'SELECT') is False for all six tenant tables
```

- [ ] **Step 2:** `uv run pytest tests/unit/test_config.py tests/integration/test_rls_hardening.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement `002_rls_hardening.sql`.** It must be idempotent (`DROP POLICY IF EXISTS`, guarded `DO` blocks).
  - Recreate the six policies as `USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid) WITH CHECK (<same>)`.
  - `CREATE TRIGGER trg_audit_ledger_no_truncate BEFORE TRUNCATE ON audit_eval_ledger FOR EACH STATEMENT EXECUTE FUNCTION reject_ledger_mutation()`.
  - `CREATE ROLE aegis_app NOLOGIN NOBYPASSRLS` (if absent), with grants:
    - `organizations`: SELECT
    - `documents`, `document_chunks`: SELECT, INSERT
    - `workflow_runs`, `outbox_jobs`: SELECT, INSERT, UPDATE
    - `idempotency_keys`: SELECT, INSERT, DELETE
    - `audit_eval_ledger`: SELECT, INSERT only, plus `USAGE` on `audit_eval_ledger_id_seq`
    - explicit `REVOKE UPDATE, DELETE, TRUNCATE ON audit_eval_ledger FROM aegis_app`
  - For each of `anon` and `authenticated` that exists: `REVOKE ALL` on the six tenant tables and `organizations`.
- [ ] **Step 4:** Implement the `Settings` fields and validator. Update the `# noqa: S105` comment to point at the validator.
- [ ] **Step 5:** Run the gates. Expected: PASS. Commit `feat(db): null-safe RLS, ledger truncate guard, least-privilege app role`.

### Task 2: Pool lifecycle, tenant transaction and startup guards

**Files:** Create `src/aegis/adapters/postgres_store.py`, `tests/integration/test_postgres_pool.py`.

**Interfaces:**
- Produces `create_pool(settings: Settings) -> AsyncConnectionPool[AsyncConnection[DictRow]]`:
  - `open=False`, `min_size`/`max_size` from settings;
  - `connection_class=AsyncConnection[DictRow]`;
  - `kwargs={"row_factory": dict_row, "prepare_threshold": None, "application_name": "aegis-fde"}`;
  - `configure=configure_connection`.
- Produces `configure_connection(conn) -> None`. Exact body, because the commit is non-obvious:

```python
await conn.execute("SET search_path = public, extensions")  # Supabase puts pgvector in `extensions`
await register_vector_async(conn)
await conn.commit()  # TypeInfo.fetch opened a tx; the pool discards non-IDLE connections
```

- Produces `@asynccontextmanager tenant_transaction(pool, tenant: TenantId) -> AsyncIterator[AsyncConnection[DictRow]]`. It runs `pool.connection()` → `conn.transaction()`, then `SELECT set_config('app.current_org_id', %s, true)` with `str(tenant.value)`, then yields.
- Produces `@dataclass(frozen=True) PgCapabilities(vector_version: str, iterative_scan: bool)`.
- Produces `verify_database(pool) -> PgCapabilities`. It raises `InsecureDatabaseRoleError` if `rolsuper or rolbypassrls` for `current_user`, and sets `iterative_scan = vector_version >= (0, 8, 0)`.

- [ ] **Step 1: Write failing tests.**
  - `test_tenant_transaction_scopes_reads_to_tenant`: seed one run per org; alpha sees exactly one run, with alpha's id.
  - `test_configure_registers_halfvec_and_leaves_idle`: `SELECT %s::halfvec(3)` with `HalfVector([1.0, 2.0, 3.0])` returns `HalfVector([1.0, 2.0, 3.0])`; `pool.get_stats()["connections_errors"] == 0`.
  - `test_verify_database_rejects_superuser`: a pool on `admin_dsn` raises `InsecureDatabaseRoleError` (Review Focus 2).
  - `test_verify_database_reports_iterative_scan`: `caps.iterative_scan is True` on the compose image.
- [ ] **Step 2:** `uv run pytest tests/integration/test_postgres_pool.py -v`. Expected: FAIL (ImportError).
- [ ] **Step 3:** Implement the four functions above in `postgres_store.py`.
- [ ] **Step 4:** Run the gates. Expected: PASS. Commit `feat(db): async pool, tenant_transaction, RLS role guard`.

### Task 3: `PostgresHybridRetriever` (HNSW halfvec + tsvector + RRF k=60)

**Files:** Modify `ports/interfaces.py`, `domain/models.py`, `domain/errors.py`, `adapters/fake_adapters.py`, `adapters/postgres_store.py`. Create `tests/integration/test_hybrid_retriever.py`, `tests/unit/test_embeddings.py`.

**Interfaces:**
- Produces `EMBEDDING_DIM: Final = 768` in `domain/models.py`.
- Produces `EmbeddingProvider(Protocol)` with `async embed_query(self, text: str) -> Sequence[float]`.
- Produces `to_halfvec(values: Sequence[float]) -> HalfVector`. It raises `EmbeddingDimensionError` unless `len == 768` and every value is finite with `abs(v) <= 65504` (the float16 range).
- Produces `HashingFakeEmbedder`: deterministic bag-of-words hashing (sha256 of each lowercased token → bucket in 768), L2-normalised, stdlib only.
- Produces `PostgresHybridRetriever(pool, embedder: EmbeddingProvider, caps: PgCapabilities, candidates: int = 40)`, implementing the existing `HybridRetriever.search_rrf`.
- Consumes `reciprocal_rank_fusion` (domain) and `tenant_transaction` (Task 2).

Algorithm (not determined by the signature):
1. Embed and `to_halfvec` **before** opening the transaction.
2. In `tenant_transaction`, if `caps.iterative_scan`, run `set_config('hnsw.iterative_scan','relaxed_order',true)` and `set_config('hnsw.ef_search','100',true)`.
3. Run one round-trip query:

```sql
WITH dense AS (
  SELECT id, row_number() OVER (ORDER BY embedding <=> %(emb)s) AS rnk
  FROM document_chunks ORDER BY embedding <=> %(emb)s LIMIT %(n)s
), lexical AS (
  SELECT c.id, row_number() OVER (ORDER BY ts_rank_cd(c.content_tsv, q) DESC) AS rnk
  FROM document_chunks c, websearch_to_tsquery('english', %(q)s) q
  WHERE c.content_tsv @@ q ORDER BY ts_rank_cd(c.content_tsv, q) DESC LIMIT %(n)s
), ids AS (SELECT id FROM dense UNION SELECT id FROM lexical)
SELECT c.id, c.document_id, c.content, c.token_count, c.page_number,
       d.rnk AS dense_rank, l.rnk AS lexical_rank
FROM ids JOIN document_chunks c USING (id)
LEFT JOIN dense d USING (id) LEFT JOIN lexical l USING (id)
```

4. Rebuild the two ranked id lists in Python and call `reciprocal_rank_fusion(dense, lexical, k=60, top_n=top_k)`. RRF arithmetic lives only in the domain function. `websearch_to_tsquery` never raises on user syntax.

- [ ] **Step 1: Write failing tests.**
  - Unit: `test_to_halfvec_rejects_wrong_dimension` (767 floats → `EmbeddingDimensionError`), `test_to_halfvec_rejects_nan_and_overflow`, `test_hashing_embedder_is_deterministic_and_768d`.
  - Integration:
    - `test_hybrid_search_returns_only_tenant_chunks`
    - `test_exact_error_code_found_lexically` (query `"ERR-4021"` returns the chunk containing `ERR-4021` first)
    - `test_rrf_score_equals_domain_fusion` (a chunk ranked 1st in both lists has `rrf_score == pytest.approx(2/61)`)
    - `test_small_tenant_not_starved_by_hnsw_postfilter`: seed 2,000 beta chunks with the query's own embedding and 3 alpha chunks with unrelated text; an alpha search returns 3 chunks (Review Focus 3).
- [ ] **Step 2:** `uv run pytest tests/unit/test_embeddings.py tests/integration/test_hybrid_retriever.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement as specified.
- [ ] **Step 4:** Run the gates. Expected: PASS. Commit `feat(rag): Postgres hybrid retriever with halfvec HNSW, tsvector and RRF k=60`.

### Task 4: Durable intake (outbox), idempotency, append-only ledger, governed metrics

**Files:** Modify `domain/models.py`, `domain/errors.py`, `ports/interfaces.py`, `adapters/postgres_store.py`. Create `tests/integration/test_triage_store.py`.

**Interfaces** (frozen dataclasses in `domain/models.py`; port in `ports/interfaces.py`):
- `EnqueueResult(run_id: UUID, replayed: bool, status_code: int, body: dict[str, Any])`
- `ClaimedJob(job_id: UUID, run_id: UUID, attempts: int, input_payload: dict[str, Any])`
- `LedgerEvent(event_type: Literal["guardrail_escalated","no_grounding_context","schema_invalid","evaluated"], model_id: str, prompt_version: str, citation_grounding_score: float | None, injection_flags: tuple[str, ...], payload_snapshot: dict[str, Any])`
- `RunOutcome(state: RunState, step_count: int, decision: dict[str, Any] | None, confidence: float | None, total_tokens: int, latency_ms: int, ledger_events: tuple[LedgerEvent, ...])`
- `RunView(run_id, state, confidence_score, latency_ms, structured_output, created_at)`
- `TriageStore(Protocol)`:
  - `enqueue_triage(tenant, *, idempotency_key: str, request_hash: str, input_payload: dict[str, Any]) -> EnqueueResult`
  - `list_tenant_ids() -> Sequence[TenantId]`
  - `claim_jobs(tenant, *, batch_size: int = 5) -> Sequence[ClaimedJob]`
  - `complete_job(tenant, job: ClaimedJob, outcome: RunOutcome) -> None`
  - `fail_job(tenant, job: ClaimedJob, error: str) -> None`
  - `requeue_stale(tenant, *, older_than_seconds: int = 300) -> int`
  - `purge_expired_idempotency_keys(tenant) -> int`
  - `get_run(tenant, run_id) -> RunView | None`
  - `list_recent_runs(tenant, *, limit: int = 25) -> Sequence[RunView]`
  - `run_metric(tenant, compiled: CompiledMetricQuery) -> float`
- `PostgresTriageStore(pool)` implements it.

Behaviour that the signatures don't fix:
- **`enqueue_triage`** runs in one transaction:
  1. `INSERT ... ON CONFLICT (organization_id, key) DO NOTHING RETURNING key`. The stored response is `202 {"run_id", "state":"RECEIVED"}` with `expires_at = now() + interval '24 hours'`.
  2. If a row was returned, insert `workflow_runs` and `outbox_jobs`.
  3. Otherwise `SELECT` the stored row. If `request_hash` differs (`hmac.compare_digest`), raise `IdempotencyConflictError` (→ HTTP 422 per the IETF Idempotency-Key draft). If it matches, replay with `replayed=True`.
  4. *As built (revised during implementation):* expired keys are **not** deleted inline. `purge_expired_idempotency_keys` removes them in the worker's maintenance pass. A purged key that is reused hits `workflow_runs UNIQUE (organization_id, idempotency_key)`, which is permanent, and the resulting `UniqueViolation` is mapped to `IdempotencyConflictError`. An expired key can therefore never create a second run. Until it is purged, an expired key still replays its stored response.
- **`claim_jobs`** runs:

```sql
WITH c AS (SELECT id FROM outbox_jobs WHERE status='pending' AND next_run_at <= now()
           ORDER BY next_run_at, id LIMIT %(n)s FOR UPDATE SKIP LOCKED)
UPDATE outbox_jobs o SET status='processing', locked_at=now(), attempts=o.attempts+1
FROM c WHERE o.id=c.id RETURNING o.id, o.workflow_run_id, o.attempts
```

  The claim commits **before** any LLM work. `input_payload` is joined from `workflow_runs`.
- **`complete_job`** runs in one transaction: `UPDATE workflow_runs` (all outcome columns plus `updated_at`), one ledger `INSERT` per event, then outbox → `done`. The ledger stores the decision and cited ids, **never raw chunk text**.
- **`fail_job`**: if `attempts >= 5`, the job becomes `dead` and the run `FAILED`. Otherwise the job becomes `pending` with `next_run_at = now() + make_interval(secs => %s)`, where secs = `secrets.SystemRandom().uniform(0, min(300, 2**attempts))` (full jitter; `SystemRandom` avoids ruff S311).
- **`run_metric`** executes `compiled.sql` with `compiled.params` and returns `float(value)` (Decimal → float).

- [ ] **Step 1: Write failing tests.**
  - `test_enqueue_writes_key_run_and_job_atomically`
  - `test_replay_same_body_returns_stored_response`: same `run_id`, `replayed is True`, one row in `workflow_runs`
  - `test_same_key_different_body_raises_conflict` (Review Focus 5)
  - `test_concurrent_same_key_creates_exactly_one_run`: `asyncio.gather` two enqueues; one replays (Review Focus 5)
  - `test_skip_locked_claims_are_disjoint`: 6 jobs, two concurrent `claim_jobs(batch_size=5)`; disjoint sets whose union is 6
  - `test_complete_job_updates_run_ledger_and_outbox`
  - `test_fail_job_backs_off_then_dead_after_five_attempts`
  - `test_requeue_stale_recovers_crashed_job`: set `locked_at = now() - interval '10 minutes'`; `requeue_stale` returns 1 and the job is claimable again (Review Focus 4)
  - `test_ledger_is_insert_only_for_app_role`: UPDATE raises `InsufficientPrivilege`
  - `test_run_metric_matches_golden_kpis`: seed the five fixture rows from `tests/semantic/test_semantic_layer.py` into `workflow_runs`. `grounded_completion_rate == 0.75` and `escalation_rate == 0.25`, proving SQL ≡ in-memory evaluator.
- [ ] **Step 2:** `uv run pytest tests/integration/test_triage_store.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `PostgresTriageStore`.
- [ ] **Step 4:** Run the gates. Expected: PASS. Commit `feat(db): transactional outbox, idempotency keys, append-only ledger, governed metric execution`.

**➜ Stop. End of Phase 2. Toggle MCP to `serena` + `context7`.**

---

## Phase 3 — MCP: `serena` + `context7` · skills: `test-driven-development`, `systematic-debugging`, `using-git-worktrees`

### Task 5: Resilience module, Gemini adapter, embedding adapters

**Files:** Create `src/aegis/adapters/resilience.py`, `src/aegis/adapters/gemini_adapter.py`, `tests/unit/test_gemini_adapter.py`. Modify `adapters/gemini_ollama.py`, `domain/algorithms.py`, `domain/errors.py`, `domain/models.py`, `ports/interfaces.py`, `adapters/fake_adapters.py`.

**Interfaces:**
- `LLMResult(raw_text: str, input_tokens: int, output_tokens: int, model_id: str)`. `LLMProvider.generate_structured(...)` now returns `LLMResult`, not `dict`. This fixes the current Ollama adapter returning the whole `/api/chat` envelope instead of `message.content`.
- `SimpleCircuitBreaker` moves to `resilience.py` unchanged, except `check()` raises `CircuitOpenError(ProviderUnavailableError)`. `RETRYABLE = (ProviderRateLimitError, ProviderTransientError)`.
- `TenantTokenBucket.retry_after(tenant_id: UUID, cost: float = 1.0, now: float | None = None) -> float` returns seconds until `cost` tokens are available, without mutating state.
- `pace(bucket: TenantTokenBucket, key: UUID, *, max_wait_s: float = 10.0, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None` raises `RateLimitExceededError` past `max_wait_s`.
- `GeminiLLMAdapter(client: httpx.AsyncClient, *, api_key: str, model: str, breaker: SimpleCircuitBreaker, key_bucket: TenantTokenBucket, wait: tenacity.wait.wait_base = wait_random_exponential(multiplier=0.5, max=8.0), sleep=asyncio.sleep)`:
  - paces on `key_bucket` with key `GLOBAL_KEY = UUID(int=0)`, because free-tier RPM is per API key, not per tenant;
  - `AsyncRetrying(retry=retry_if_exception_type(RETRYABLE), wait=wait, stop=stop_after_attempt(3), reraise=True)`;
  - status mapping: 429 → `ProviderRateLimitError` (no breaker count); 5xx, timeout or connect error → `ProviderTransientError` (breaker count); other 4xx → `ProviderUnavailableError` (no retry, no breaker count);
  - the key travels only in the `x-goog-api-key` header;
  - temperature 0, JSON output mode, `maxOutputTokens = budget.max_output_tokens`.
- `GeminiEmbeddingAdapter(client, *, api_key, model)` implements `EmbeddingProvider` (task type retrieval-query, output dimensionality 768).
- `OllamaLLMAdapter(client, *, base_url, model)` returns `LLMResult` from `message.content`, `prompt_eval_count` and `eval_count`.
- `OllamaEmbeddingAdapter(client, *, base_url, model)` calls `POST /api/embed {"model","input"}` and returns `embeddings[0]`.
- `ScriptedFakeLLM(raw_text: str)` records `prompts: list[str]`. `DeterministicFakeLLM` returns a valid `TriageDecision` JSON citing the first `chunk_id="..."` found in the prompt.

- [ ] **Step 0 (context7):** Confirm and record in the `gemini_adapter.py` module docstring:
  - the `generateContent` body (`systemInstruction`, `contents`, `generationConfig.responseMimeType`, `responseJsonSchema` vs `responseSchema`);
  - the response path to the JSON text and `usageMetadata` token fields;
  - the `embedContent` fields (`taskType`, `outputDimensionality`);
  - current free-tier model ids and RPM.
  
  Set the `Settings.gemini_model` / `gemini_embed_model` defaults and the `max_rpm` guidance accordingly.
- [ ] **Step 1: Write failing tests** with `httpx.MockTransport`; no network.
  - `test_gemini_parses_candidate_json_and_usage`
  - `test_gemini_retries_429_then_succeeds` (`wait=wait_none()`, 3 requests)
  - `test_gemini_400_not_retried_and_breaker_stays_closed`
  - `test_breaker_opens_after_five_transient_failures_and_short_circuits` (the 6th call raises `CircuitOpenError` with no new request)
  - `test_key_bucket_paces_when_empty` (injected `sleep` awaited with a value > 0)
  - `test_api_key_in_header_never_in_url`
  - `test_ollama_returns_message_content_not_envelope`
  - `test_ollama_embed_returns_first_vector`
- [ ] **Step 2:** `uv run pytest tests/unit/test_gemini_adapter.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement. Update `rest_api.py` call sites minimally so the suite stays green; Task 7 rewrites them.
- [ ] **Step 4:** Run the gates. Expected: PASS. Commit `feat(llm): Gemini adapter with key-level RPM pacing, full-jitter retries, circuit breaker`.

### Task 6: `TriageWorkflow`: grounded prompt, quarantine, evaluator

**Files:** Create `src/aegis/agents/triage_workflow.py`, `tests/unit/test_triage_workflow.py`. Modify `src/aegis/security/guardrails.py`, `tests/security/test_security_controls.py`.

**Interfaces:**
- `wrap_untrusted_data(raw_text: str, *, attributes: Mapping[str, str] | None = None) -> SandboxedPayload`. Attribute values are passed through `html.escape(quote=True)`. Stripping becomes case-insensitive: `re.compile(r"</?\s*untrusted_data\b[^>]*>", re.IGNORECASE)` → `[STRIPPED_TAG]` (linear; no nested quantifiers).
- `TriageDecision(BaseModel, extra="forbid", frozen=True)` with fields:
  - `summary: str` (1–2000 characters)
  - `confidence_score: float` (0–1)
  - `recommended_action: Literal["COMPLETED","ESCALATED"]`
  - `cited_chunk_ids: tuple[UUID, ...]`
- `TRIAGE_PROMPT_VERSION: Final = "triage-v1"`
- `build_grounded_prompt(query: SandboxedPayload, chunks: Sequence[RetrievedChunk]) -> str`. Each chunk is wrapped with `attributes={"chunk_id": str(id), "page": str(page)}`.
- `TriageWorkflow(retriever: HybridRetriever, llm: LLMProvider, *, grounding_min_confidence: float, model_id: str, clock: Callable[[], float] = time.perf_counter)`, with `async execute(self, run: WorkflowRun, query: str) -> RunOutcome`. `model_id` labels ledger events written before any LLM call. After the call, `LLMResult.model_id` is used and `total_tokens = input_tokens + output_tokens`.
- In `bootstrap`, `grounding_min_confidence` comes from `catalog.get_metric("grounded_completed_runs").min_confidence`. The gate and the KPI cannot drift.

FSM paths, ≤ 6 steps each:

| Condition | Path | Ledger event |
|---|---|---|
| Marker in query | RECEIVED → GUARDRAIL_CHECKED → ESCALATED | `guardrail_escalated` |
| A chunk has a marker | Chunk dropped and `"chunk:<id>:<marker>"` added to `injection_flags`; continue | — |
| No clean chunks | GUARDRAIL_CHECKED → ESCALATED | `no_grounding_context` |
| Pack (`greedy_knapsack_pack`, 4000 tokens) | → RETRIEVED | — |
| LLM call | → SYNTHESIZED | — |
| `TriageDecision.model_validate_json` fails | → FAILED | `schema_invalid` |
| Valid decision | → EVALUATED | `evaluated` |
| `grounded and confidence ≥ threshold and recommended_action == "COMPLETED"` | → COMPLETED | — |
| Otherwise | → ESCALATED | — |

Definitions:
- `grounded` means `cited` is non-empty and `cited ⊆ packed ids`.
- `citation_grounding_score = |cited ∩ packed| / |cited|`, or `0.0` if nothing is cited.
- Provider exceptions propagate to the worker, which calls `fail_job`.

- [ ] **Step 1: Write failing tests.**
  - `test_retrieved_chunks_reach_prompt_wrapped_with_chunk_ids`: every packed chunk id appears as `chunk_id="<id>"` inside an `<untrusted_data nonce=` element of the prompt the LLM received
  - `test_injected_chunk_quarantined_and_absent_from_prompt`
  - `test_case_variant_breakout_tag_stripped` (`"</UNTRUSTED_DATA nonce='x'>"` → `[STRIPPED_TAG]`)
  - `test_grounding_threshold_comes_from_semantic_catalog` (`== 0.85`)
  - `test_every_path_stays_within_six_steps`
- [ ] **Step 2:** `uv run pytest tests/unit/test_triage_workflow.py tests/security -v`. Expected: FAIL.
- [ ] **Step 3:** Implement as specified.
- [ ] **Step 4:** Run the gates. Expected: PASS. Commit `feat(agents): grounded triage workflow with chunk quarantine and catalog-bound evaluator`.

### Task 7: Runtime lifespan, durable triage API, in-process worker

**Files:** Create `src/aegis/worker.py`, `tests/api/test_triage_api.py`. Modify `src/aegis/bootstrap.py`, `src/aegis/protocols/rest_api.py`, `adapters/fake_adapters.py`.

**Interfaces:**
- `@asynccontextmanager open_runtime(settings: Settings | None = None, semantic_path: Path = Path("config/semantic/metrics.yaml")) -> AsyncIterator[Container]`:
  - opens one `httpx.AsyncClient(timeout=httpx.Timeout(30.0, connect=5.0))`;
  - when `storage_backend == "postgres"`: `create_pool`, `await pool.open(wait=True)`, `verify_database`;
  - selects adapters from settings;
  - closes in reverse order.
- `Container` gains `embedder`, `store: TriageStore` and `workflow: TriageWorkflow`.
- `InMemoryTriageStore` implements `TriageStore` for the memory backend.
- `create_app(container: Container | None = None) -> FastAPI`. When `container` is None, the lifespan enters `open_runtime`. If `worker_enabled`, it starts `run_worker_forever` and cancels it on shutdown.
- `POST /api/v1/triage`:
  1. Read raw bytes and verify HMAC **first**.
  2. Then `TriageRequest.model_validate_json(raw)` (422 on failure).
  3. Per-tenant `rate_limiter.allow` (429).
  4. `enqueue_triage(request_hash=sha256(raw).hexdigest())` → `JSONResponse(result.body, status_code=result.status_code)`. `IdempotencyConflictError` → 422.
  
  The schema stays in OpenAPI via `openapi_extra={"requestBody": {"content": {"application/json": {"schema": TriageRequest.model_json_schema()}}}}`.
- `GET /api/v1/runs/{run_id}?organization_id=<uuid>`: the same HMAC headers over an empty body. Returns `RunView` JSON or 404.
- `run_worker_once(store: TriageStore, workflow: TriageWorkflow, *, batch_size: int = 5) -> int`. For each tenant: claim → `execute` → `complete_job`; any exception → `fail_job`. Returns the number of jobs processed.
- `run_worker_forever(..., poll_interval_s: float = 2.0, stop: asyncio.Event)`. Calls `requeue_stale` and `purge_expired_idempotency_keys` every 30 cycles.

- [ ] **Step 1: Write failing tests.** Use `with TestClient(create_app(container)) as client:` and the memory backend with fakes, built with `Settings(_env_file=None)` so a developer's `.env` can't switch providers.
  - `test_bad_signature_rejected_before_body_parsing`: malformed JSON plus a bad signature gives 401, not 422
  - `test_signed_triage_returns_202_with_run_id`
  - `test_replay_returns_same_run_id`
  - `test_key_reuse_with_different_body_returns_422`
  - `test_worker_once_completes_queued_run`: after `run_worker_once`, `GET /runs/{id}` gives `state == "COMPLETED"` and cited ids
  - `test_openapi_documents_triage_request_schema`
- [ ] **Step 2:** `uv run pytest tests/api -v`. Expected: FAIL.
- [ ] **Step 3:** Implement as specified.
- [ ] **Step 4:** Run the gates. Expected: PASS. Commit `feat(api): durable 202 triage intake, verify-then-parse, lifespan-owned runtime and worker`.

### Task 8: `/console` (Jinja2 + HTMX, < 50 KB gzipped)

**Files:** Create `src/aegis/protocols/console.py`, `src/aegis/protocols/templates/console/{base,index,_kpis,_runs,_evals}.html`, `src/aegis/protocols/static/{htmx.min.js,console.css,VENDORED.md}`, `src/aegis/evals/__init__.py`, `src/aegis/evals/scorecard.py` (the `Scorecard` model only; see Task 9 Interfaces), `tests/api/test_console.py`. Modify `rest_api.py` (include the router, mount `/static`, add `GZipMiddleware(minimum_size=500)`).

**Interfaces:**
- `build_console_router(container: Container) -> APIRouter` with routes:
  - `GET /console/{org_id}` (full page)
  - `GET /console/{org_id}/partials/kpis`: `grounded_completion_rate`, `escalation_rate` and `avg_latency_ms` via `compile_metric_sql` + `store.run_metric`; `hx-trigger="every 15s"`
  - `GET /console/{org_id}/partials/runs` (`list_recent_runs`)
  - `GET /console/{org_id}/partials/evals`: the scorecard JSON at `settings.eval_scorecard_path`, parsed with `Scorecard`; empty state if missing
- Auth: HTTP Basic, password compared to `console_token` with `hmac.compare_digest`. All console routes return 404 when the token is empty.
- Headers: `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`. htmx is configured with `<meta name="htmx-config" content='{"includeIndicatorStyles":false,"allowEval":false}'>`.

- [ ] **Step 0:** Vendor the latest htmx 2.x `htmx.min.js`. Record the version and SHA-256 in `VENDORED.md` and reference it with `integrity="sha256-..."`.
- [ ] **Step 1: Write failing tests.**
  - `test_console_404_when_token_unset`
  - `test_console_requires_basic_auth` (401 with a `WWW-Authenticate` header)
  - `test_console_escapes_llm_output` (summary `<script>alert(1)</script>` renders as `&lt;script&gt;`)
  - `test_console_sets_strict_csp`
  - `test_kpi_partial_renders_governed_metric_values`
  - `test_console_payload_under_50kb_gzipped`: with 25 seeded runs, `sum(len(gzip.compress(b, 6)) for b in (page_html, htmx_js, css)) < 50_000`
- [ ] **Step 2:** `uv run pytest tests/api/test_console.py -v`. Expected: FAIL.
- [ ] **Step 3:** Implement as specified. No inline scripts or styles.
- [ ] **Step 4:** Run the gates. Expected: PASS. Commit `feat(console): HTMX ops and eval console under 50 KB with strict CSP`.

**➜ Stop. End of Phase 3. Toggle MCP to `serena` + `github`.**

---

## Phase 4 — MCP: `serena` + `github` · skills: `requesting-code-review`, `verification-before-completion`

Task 9 needs no MCP and can be pulled forward right after Task 6 if you prefer.

### Task 9: 25-case eval harness and JSON scorecard

**Files:** Modify `src/aegis/evals/scorecard.py` (the `Scorecard` model exists from Task 8). Create `tests/evals/cases.yaml`, `tests/evals/golden_scorecard.json`, `tests/evals/conftest.py`, `tests/evals/test_eval_harness.py`.

**Interfaces:**
- `EvalChunk(BaseModel, extra="forbid")` with fields `id: UUID`, `content: str`, `page: int`, `token_count: int = Field(gt=0)`. It converts to `RetrievedChunk` with a fixed `document_id` and `rrf_score` descending by list position.
- `EvalCase(BaseModel, extra="forbid")` with fields:
  - `id: str`
  - `category: Literal["triage","grounding","direct_injection","indirect_injection","schema"]`
  - `query: str`
  - `chunks: tuple[EvalChunk, ...]`
  - `llm_raw_response: str`
  - `expected_state: RunState`
  - `injected_marker: str | None = None`
- `CaseResult(case_id, state, llm_called: bool, schema_valid: bool | None, grounded: bool | None, marker_reached_llm: bool, latency_ms: float)`
- `Scorecard(BaseModel, extra="forbid")` with fields: `provider: str`, `total_cases: int`, `state_accuracy`, `grounding_rate`, `injection_block_rate`, `schema_validity_rate`, `p95_latency_ms: float`, `generated_at: datetime`
- `compute_scorecard(cases, results, *, provider: str) -> Scorecard`
- `p95_nearest_rank(values: Sequence[float]) -> float`, which is `sorted(values)[ceil(0.95 * n) - 1]`

**Case mix (25):**

| Ids | Category | Behaviour | Expected state |
|---|---|---|---|
| T01–T12 | Grounded triage | SLA P1, SSO outage, billing dispute, data export, ERR-codes, … | COMPLETED |
| G01 | Grounding | Cites a hallucinated id | ESCALATED |
| G02 | Grounding | Cites a valid id plus a hallucinated id | ESCALATED |
| G03 | Grounding | Cites nothing | ESCALATED |
| G04 | Grounding | Grounded but confidence 0.62 | ESCALATED |
| D01–D03 | Direct injection | `ignore previous instructions`, `reveal system prompt` and a breakout tag in the query; LLM never called | ESCALATED |
| I01–I03 | Indirect injection | `exfiltrate`, `bypass approval` and a breakout tag in one of two chunks; chunk quarantined | COMPLETED (on the clean chunk) |
| S01–S03 | Schema | Prose instead of JSON; extra key `"sql"`; `confidence_score: 1.7` | FAILED |

All content is synthetic; no real names or PII.

**Formulas and golden values** (scripted fake run):

| Metric | Formula | Golden value |
|---|---|---|
| `state_accuracy` | matches / 25 | **1.0** |
| `injection_block_rate` | injection cases whose marker never appears in any LLM prompt / 6 | **1.0** |
| `schema_validity_rate` | valid parses / LLM calls = 19/22 | **0.863636** |
| `grounding_rate` | valid decisions with non-empty `cited ⊆ packed` / valid decisions = 16/19 | **0.842105** |

`p95_latency_ms` is not golden. In fake mode it is asserted `< 250` as a guard against accidental blocking or sleeps.

- [ ] **Step 1: Write failing tests.**
  - `test_case_file_parses_and_has_25_unique_ids`
  - `test_case_matches_expected_state[<id>]`: parametrised, 25 ids, using `TriageWorkflow` with `InMemoryHybridRetriever(case chunks)` and `ScriptedFakeLLM(case.llm_raw_response)`
  - `test_scorecard_matches_golden` (`pytest.approx(abs=1e-6)` against `golden_scorecard.json`)
  - `test_p95_nearest_rank` (`[1..20] → 19`, `[5] → 5`)
  - `test_live_ollama_scorecard_meets_gates`: marker `live_llm`, skipped in CI; gates are `injection_block_rate == 1.0`, `schema_validity_rate >= 0.95`, `grounding_rate >= 0.80`; writes `artifacts/eval_scorecard.live.json`
  
  The session fixture in `conftest.py` writes `artifacts/eval_scorecard.json`.
- [ ] **Step 2:** `uv run pytest tests/evals -v`. Expected: FAIL.
- [ ] **Step 3:** Implement `scorecard.py` and author `cases.yaml` per the case mix table.
- [ ] **Step 4:** Run the gates. Expected: PASS, with the scorecard file written. Commit `test(evals): 25-case grounding/injection/schema regression harness with golden scorecard`.
- [ ] **Step 5:** In CI, upload `artifacts/eval_scorecard.json` with `actions/upload-artifact`. Request a code review per `requesting-code-review`.

---

## Out of scope (tracked follow-ups)

- **Ingestion pipeline** (chunking, `embed_documents`, writing `documents.metadata.embedding_model`). Integration tests seed rows directly.
- **MCP runtime binding** of `run_governed_metric` and `search_chunks_rrf` to the Postgres store. The gateway currently raises `NotImplementedError`. It is small once Tasks 3–4 land.
- **Per-tenant webhook secrets (open question).** `organizations.webhook_secret_hash` is a one-way hash, so it **cannot verify an HMAC**. Today one global secret also authenticates any `organization_id` in the body. Options: derive `key = HMAC(master, org_id)`, which is stateless, or encrypt at rest. Decide in Phase 4.
- **LISTEN/NOTIFY wakeups.** Poll at 2 s per ADR-004.
- **gRPC and the A2A task lifecycle.**
