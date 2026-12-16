# Aegis-FDE System Design

> Status: living document · Last verified: 2026-12-08 (§0 and §2.2: 2026-12-16) · Code: `src/aegis` · Decisions: `docs/adr/`
>
> Numbers marked **measured** come from `scripts/measure_footprint.py`
> (`docs/benchmarks/footprint.json`: local Docker, PostgreSQL 17.8, pgvector 0.8.1, Python 3.12)
> or from the test suite. Free-tier quotas are vendor-published values, linked in
> [Sources](#sources). Vendors change them, so re-check before deploying.

## 0. What the system does

Aegis-FDE is a **starter kit for multi-tenant RAG backends**. Postgres row-level security
keeps each tenant's documents apart, every answer cites the passage it came from, and a
question the documents can't answer goes to a person. Ticket triage is the worked example:

1. An operator loads a tenant's documents with `scripts/ingest.py` or the quick start.
   Markdown is split at headings, each chunk is embedded, and the chunks are written as the
   app role, so row-level security scopes every write. Unchanged documents are skipped, and
   changed ones are replaced.
2. A customer system sends a signed webhook ("What is the triage deadline for this P1?").
3. Aegis stores it durably and returns `202 {run_id}`.
4. A background worker retrieves that tenant's policy chunks (hybrid vector + keyword search).
5. A local or free-tier LLM produces a schema-checked decision with citations. The default
   is offline: an extractive answerer quotes the best-matching passage, and its score is term
   coverage, a heuristic rather than a probability.
6. The run ends `COMPLETED` only if every citation was actually retrieved and the confidence
   clears a governed threshold. Otherwise it ends `ESCALATED` to a human, or `FAILED`.
7. With Postgres, every outcome is written to an append-only ledger. The KPIs come from
   declarative YAML metrics.

`docs/CUSTOMISING.md` covers what a production version usually changes.

### 0.1 Optional compliance evidence module

The kit also includes a read-only compliance module (ADR-013 to ADR-016; usage in
`docs/compliance.md`). The triage path does not depend on it:

1. A tenant posts a signed request carrying its SBOM (CycloneDX or SPDX JSON), a framework
   (EU CRA Art. 14, FedRAMP CR26 VDR or FDA postmarket), and optional operator evaluations.
2. Aegis queries OSV.dev for the SBOM's exact package versions and the CISA KEV catalog for
   exploitation status. These two hosts are its only outbound calls, and both fail closed.
3. Detection times come from a per-tenant ledger in which they can only move earlier. Operator
   evaluations merge rather than replace: a basis instant only moves earlier, an asserted
   obligation never clears, a completion is write-once (ADR-016), so a resubmission cannot
   relax a deadline.
4. Each finding gets the framework's SLA clocks. The dossier adds a gap checklist and a
   methodology section, is serialized canonically, and is SHA-256-hashed into an append-only
   log.
5. The signed API, and the console's Compliance tab, serve the exact stored bytes as JSON,
   Markdown or a byte-deterministic ZIP. Live countdowns are recomputed from the stored
   deadlines without calling a feed. With a signing key configured, the dossier carries a
   detached Ed25519 signature over its exact bytes, so an auditor verifies it offline against
   the published JWKS (ADR-016); a component that leaves the SBOM keeps its open obligations
   visible in the dossier's withdrawn section.
6. The background worker re-checks each watchlist's stored SBOM against fresh feeds every
   6 h by default. A new KEV listing therefore starts its clock without a new upload; the
   clock still counts from the listing date. Where the process is not long-lived (a serverless
   host), dossiers advance on upload or on a call to the evaluation endpoint instead.

```mermaid
flowchart LR
    subgraph Customer
      SYS[Ticketing / ops system]
    end
    OPS[Operator<br/>scripts/ingest.py]
    subgraph Aegis["Aegis process (FastAPI + asyncio worker, 1 container)"]
      API[REST intake<br/>tenant HMAC → parse → rate limit]
      WK[Outbox worker<br/>claim → FSM → complete]
      WF[TriageWorkflow FSM<br/>guardrails · RAG · schema gate]
      CON[Operator console<br/>Jinja2 + htmx]
      MCP[Read-only MCP gateway]
    end
    subgraph PG["PostgreSQL + pgvector (FORCE RLS)"]
      T1[(workflow_runs<br/>outbox_jobs<br/>idempotency_keys)]
      T2[(document_chunks<br/>HNSW halfvec + GIN tsvector)]
      T3[(audit_eval_ledger<br/>append-only)]
    end
    LLM[Ollama local / Gemini free tier<br/>synthetic data only]
    OPS -- app role, tenant tx --> T2
    SYS -- signed POST --> API
    API -- one tenant tx --> T1
    WK -- SKIP LOCKED claim --> T1
    WK --> WF
    WF -- tenant tx --> T2
    WF -- no tx open --> LLM
    WK -- tenant tx --> T3
    CON -- governed SQL --> T1
    MCP -- compiled metric SQL --> T1
```

---

## 1. Architecture decisions (ADRs)

| ADR | Decision | Main rejected alternative | Quantitative exit trigger |
|---|---|---|---|
| [001](adr/001-modular-monolith.md) | Modular monolith (`domain/ ports/ adapters/ agents/ protocols/ security/ semantic/`) | Microservices | More than 3 teams deploying independently, or one module needing its own scaling profile |
| [002](adr/002-unified-postgres-pgvector.md) | One Postgres for relational data, `halfvec(768)` HNSW and `tsvector` GIN | Dedicated vector DB plus a separate search engine | More than 5M chunks, or hybrid p95 above 300 ms after tuning |
| [003](adr/003-deterministic-fsm.md) | Explicit FSM `dict[RunState, frozenset[RunState]]` with a 6-step ceiling | Autonomous agent loops | Workflows needing more than 10 states or real branching plans |
| [004](adr/004-transactional-outbox.md) | Postgres transactional outbox with `FOR UPDATE SKIP LOCKED` | `BackgroundTasks`, Celery + Redis | More than 20 jobs/s sustained, or p99 queue wait above 5 s |
| [005](adr/005-fastapi-thin-ui.md) | Server-rendered Jinja2 + vendored htmx console | Next.js SPA | Product UI needs beyond the operator dashboard |
| [006](adr/006-zero-cost-hosting.md) | Render Free (or Vercel Hobby) with Supabase/Neon Free | Paid PaaS from day one | See §2.4 upgrade triggers |
| [007](adr/007-protocol-selection-rest-grpc-mcp-a2a.md) | REST for writes and webhooks, read-only MCP for tool context, signed A2A cards for delegation | One protocol for everything | Partner demand for gRPC streaming |
| [008](adr/008-micro-agent-decomposition-and-trust-boundaries.md) | Every agent manifest has fewer than 10 tools and fewer than 10 topics (architecture test) | General-purpose agents | Never: this is a safety invariant |
| [009](adr/009-tenant-scoped-async-intake-and-connection-topology.md) | Per-tenant outbox claims under RLS, no transaction across LLM calls, 4-connection pool, NOBYPASSRLS login | BYPASSRLS worker role | More than 200 tenants, or poll cycles above 1 s |
| [010](adr/010-offline-regression-evals.md) | 25-case deterministic eval suite through the production workflow, with a golden scorecard | LLM-as-judge in CI | Real traffic available, which enables weekly sampled cases |
| [011](adr/011-per-tenant-webhook-keys.md) | Per-tenant webhook keys derived by HMAC from a master key; versions (not secrets) in `organizations`; rotation with a grace window | Encrypted stored secrets; Ed25519 request signing | A tenant needs non-repudiation, or master-key rotation without a flag day |
| [012](adr/012-ed25519-agent-cards.md) | A2A cards signed with Ed25519 detached JWS over the JCS-canonical card; keys fetched only from the card domain's own JWKS | Shared-secret HMAC cards; PyJWT/joserfc; X.509 | A partner needs organizational identity beyond its domain |
| [013](adr/013-read-only-sbom-advisory-feeds.md) | Compliance inputs are the declared SBOM plus OSV.dev and CISA KEV only: two-host allowlist, no redirects, streaming size caps, fail closed; "actively exploited" means KEV-listed or operator-recorded | Active scanning; fetching tenant SBOM URLs; local OSV mirror | Signed SBOM attestations or VEX become available as inputs |
| [014](adr/014-deterministic-sla-clocks.md) | SLA tiers are cited data (`verified: false`); one pure UTC state machine; detection only moves earlier (merge, `LEAST()`, trigger); canonical dossier bytes in an append-only hash log | Windows hardcoded in code; business-day calendars; stored delta cursors | A regime needs a window kind the four existing ones cannot express |
| [015](adr/015-unattended-watchlist-rechecks.md) | Uploads store the parsed SBOM, framework and evidence; the worker re-checks due watchlists against fresh OSV/KEV data, paced per pass and per tenant, failing closed; a re-check lands only on the upload revision it read; clocks carry `revised_at` so pollers see additions | Tenant-scheduled re-uploads; storing raw SBOM bytes; a separate scheduler | More than one replica (run re-checks on one) |
| [016](adr/016-trustworthy-compliance-evidence.md) | Operator input merges, never relaxes (basis moves earlier, obligations latch, completions write-once); removed findings surface in a `withdrawn` section; dossiers signed on read with a detached Ed25519 JWS under their own key, verifiable offline; one evaluation recorded without re-uploading the SBOM | Reject-on-relax; stored signatures; sign at write time; reuse the A2A key | Signed SBOM/VEX attestations replace operator-entered evaluations |

---

## 2. $0 economics

### 2.1 Free-tier envelope (vendor-published, re-verify before deploying)

| Resource | Free allowance | Hard constraint we design around | Source |
|---|---|---|---|
| **Render Free** web service | 512 MB RAM, 0.1 CPU, 750 instance-hours/month | Spins down after 15 min idle, so the first request after idle is a cold start. Ephemeral filesystem. No free background workers. | [render.com/docs/free](https://render.com/docs/free) |
| **Vercel Hobby** (alternative) | Python functions: 2 GB memory, up to 300 s duration, 500 MB bundle | **Non-commercial use only.** No long-lived process, so the worker would need a cron trigger. | [vercel.com/docs/functions/limitations](https://vercel.com/docs/functions/limitations) |
| **Supabase Free** | 500 MB database, 5 GB egress, 2 projects | Pauses after 1 week of inactivity. Direct connection is IPv6-only, so IPv4 hosts use the Session pooler (port 5432). | [supabase.com/pricing](https://supabase.com/pricing), [project pausing](https://supabase.com/docs/guides/platform/free-project-pausing.md), [pooling](https://supabase.com/docs/guides/database/connecting-to-postgres/pooling-and-limits) |
| **Neon Free** (alternative) | 1 GB storage/project, 100 CU-hours/project/month, up to 100 projects | Scales to zero after 5 min (first query wakes it). Pooled endpoints use transaction-mode PgBouncer. | [neon.com free-plan guide](https://neon.com/guides/neon-vs-supabase-free-plan) |
| **Google Cloud Run** (not chosen) | 2M requests and 180k vCPU-seconds/month | Requires a billing account, so it is not strictly $0-upfront. | [cloud.google.com/run/pricing](https://cloud.google.com/run/pricing) |
| **Gemini API free tier** | Per-project RPM/TPM/RPD; the authoritative numbers are in AI Studio for your project | Third-party guides report daily caps for Flash models cut sharply in Dec 2025. Free-tier prompts may be used to improve Google products, so **synthetic data only**. | [rate limits](https://ai.google.dev/gemini-api/docs/rate-limits), [quota](https://ai.google.dev/gemini-api/docs/quota) |
| **Ollama** (local) | Unlimited, runs on your hardware | `qwen2.5:7b` needs about 5 GB RAM, so it **cannot** run on any free host. It is for development and on-prem customers. | — |
| **GitHub Actions** | Free for public repositories | The CI integration job runs a pgvector service container. | — |

**Design budgets derived from the table.** Each budget sits below the platform limit, which
leaves headroom for spikes and bloat:

- process RAM under **250 MB** (Render limit: 512 MB);
- database under **400 MB** (Supabase limit: 500 MB);
- at most **4** database connections per process;
- provider-wide LLM pacing of **12 RPM**, held globally because Gemini quotas apply per
  project, not per tenant.

### 2.2 Measured footprint

| Quantity | Measured | Budget | Headroom |
|---|---|---|---|
| API process RSS after startup (fresh interpreter, routes loaded, lifespan run) | **77.7 MB** | 250 MB | 172 MB (69%) |
| On-disk bytes per chunk (heap + TOAST + HNSW + GIN + btree), 120-word chunks | **6,559 B** | — | — |
| ↳ HNSW `halfvec(768)` index, m=16 / ef_construction=64 | 2,050 B/chunk | — | — |
| ↳ heap + TOAST (content + 1.5 KB halfvec) | 3,408 B/chunk | — | — |
| ↳ GIN `tsvector` | 988 B/chunk | — | — |
| Projected 50k chunks | **313 MB** | 400 MB | 87 MB |
| Chunks that fit the 400 MB budget with a 20% reserve for runs, ledger and bloat | **≈ 51,000** | — | — |
| Hybrid query (embed + HNSW + FTS + RRF), 5k chunks, as the NOBYPASSRLS role | **p50 5.7 ms · p95 6.8 ms** (three runs on 16 December 2026: p95 6.75, 7.37 and 8.66 ms; earlier runs on the same laptop: p95 17.7 ms and 31 ms) | p95 under 300 ms | about 10–44× |
| Outbox claim, 40k pending jobs across 20 tenants (with migration 003) | **0.15 ms, 13 buffers** | under 5 ms | — |

`halfvec` is decisive here. Rebuilding the measured breakdown with float32 `vector(1536)`
(6 KB per vector in both the heap and the HNSW index) gives about 15.8 KB per chunk. That is
about 21k chunks in the same budget, 2.4× fewer.

### 2.3 Capacity in business terms

- **Storage:** about 51k chunks is roughly 2,500 policy documents of 20 chunks each, shared
  across all tenants on the free database.
- **LLM:** one triage run makes 1 embedding call and at most 1 generation call. Runs that are
  escalated early, at the guardrail or for lack of context, make **no** generation call. At the
  12 RPM pacing ceiling that is at most 720 generations an hour. In practice the binding limit
  is the Gemini **daily** cap shown in AI Studio. Budget for `RPD ÷ 2` runs a day, because
  embeddings may count against the same project quota.
- **Intake:** intake is not LLM-bound. It does one tenant transaction (three inserts) per
  webhook, limited to 60/min per tenant by the token bucket.

### 2.4 Upgrade triggers (quantitative)

| Signal (watch) | Threshold | Action |
|---|---|---|
| `pg_database_size()` | Above 320 MB (80% of budget), or above 40k chunks | Move the database to a paid tier (Supabase Pro or Neon Launch). No code change; the DSN switches. |
| Peak RSS (`/proc/self/status`) | Above 200 MB | Profile first. If the growth is legitimate, move to a paid instance with 1 GB. |
| Cold-start impact | Any customer SLA on webhook acknowledgement, or more than 5% of webhooks retried by the sender after a cold start | Paid always-on instance (removes the 15-minute spin-down) |
| Gemini 429s | More than 1% of calls over 24 h, or daily requests above 80% of the AI Studio RPD | Paid Gemini tier. **Mandatory regardless** before any real customer data, because the free tier is synthetic-only. |
| Queue | p99 claim-to-complete wait above 5 s, or more than 20 jobs/s | Dedicated worker service (ADR-004/009 exits) |
| Tenants | More than 200 (poll cycle cost grows with tenant count) | `SECURITY DEFINER` "tenants with work" function (ADR-009) |
| Replicas | More than 1 API instance | Move rate limits from in-process buckets to Postgres or Redis |

**What $0 honestly buys.** It buys a production-shaped pilot on synthetic data, with real
isolation, durability, evals and observability. It does not buy processing real customer
data with a free-tier LLM. The first dollar goes to a paid LLM tier (or a customer-hosted
Ollama), not to compute.

---

## 3. Technology stack and justification

| Package | Role | Why this one | Rejected alternative (why) | Cost to runtime |
|---|---|---|---|---|
| Python 3.11+ / `uv` | Language, environment, lockfile | Ecosystem for AI work. `uv` gives reproducible, fast installs. | Poetry (slower, separate resolver) | — |
| FastAPI + Starlette | HTTP, lifespan, dependency injection via `Annotated` | Async-native, OpenAPI for free, lifespan owns resources | Django (heavier ORM-centric stack), Flask (sync) | Part of the 77.7 MB |
| uvicorn[standard] | ASGI server | uvloop + httptools; single worker fits 512 MB | gunicorn multi-worker (multiplies RAM) | — |
| Pydantic v2 + pydantic-settings | Parse every boundary (`extra="forbid"`), typed `SecretStr` settings | Rust core, strict mode, one parse at the edge | marshmallow, attrs + cattrs | — |
| psycopg 3 + psycopg_pool | Async Postgres, pooling, `COPY` | Native async, server-side binding, `prepare_threshold=None` for poolers | asyncpg (fast, but its own type system and pool; psycopg has first-party pgvector support and sync/async parity used by tests and scripts), SQLAlchemy (removed: an ORM adds nothing to hand-written RLS SQL) | 4 connections maximum |
| pgvector (python) | `HalfVector` adapter | Pure Python, no numpy needed | pulling in numpy (≈ 20 MB RSS when imported) | ~0 |
| httpx | One shared `AsyncClient` for Ollama and Gemini | HTTP/1.1 keep-alive pooling, `MockTransport` for tests | aiohttp (no transport mocking), vendor SDKs (heavy, hide retries) | — |
| cryptography | Ed25519 signatures for A2A agent cards (ADR-012) | Audited OpenSSL-backed primitives with prebuilt wheels; JWS framing kept in about 200 lines of our own code, one algorithm only | PyJWT or joserfc (more surface and algorithms than one EdDSA scheme needs); PyNaCl (libsodium, fine, but less ubiquitous) | ≈ 5 MB RSS (measured) |
| tenacity | Retries with full-jitter backoff | Declarative, async-aware, testable (`wait_none` in tests) | Hand-rolled loops | — |
| structlog | Structured key-value logs with bound context | Cheap, machine-parseable; events carry ids and error types, never payloads | stdlib logging alone | — |
| PyYAML | Semantic metric catalog | `safe_load` only, parsed into Pydantic | TOML (weak for nested specs) | — |
| Jinja2 + htmx 2.0.11 (vendored, SRI) | Operator console | Autoescaped server rendering; 16.8 KB gzipped JS; works without JS | React/Next (build chain, larger payload, CSP friction) | — |
| PostgreSQL 17 + pgvector 0.8.1 | Single data platform | RLS, HNSW `halfvec`, GIN FTS, `SKIP LOCKED`, all in one transaction | Pinecone/Qdrant plus Elasticsearch (three systems, no shared transaction, no RLS) | Free tier |
| Ollama `qwen2.5:7b` / `nomic-embed-text` | Local LLM and embeddings (768-d) | Private by construction; 768-d matches `halfvec(768)` | torch / sentence-transformers in-process (**forbidden**: about 1 GB RSS) | Off-box |
| pytest, pytest-asyncio, mypy --strict, ruff | Quality gates | Function-scoped event loops; strict typing of the whole of `src/` | — | Dev only |

**Quality gates.** Every change passes `ruff check`, `ruff format --check`, `mypy --strict` and
`pytest`, and CI enforces the same gates. `CONTRIBUTING.md` lists them with the invariants a
change must keep.

---

## 4. Data model

```mermaid
erDiagram
    organizations ||--o{ documents : owns
    organizations ||--o{ document_chunks : owns
    documents ||--o{ document_chunks : "split into"
    organizations ||--o{ workflow_runs : owns
    workflow_runs ||--o| outbox_jobs : "queued by (≤1 active)"
    organizations ||--o{ idempotency_keys : owns
    workflow_runs ||--o{ audit_eval_ledger : "audited by"
    organizations {
        uuid id PK
        text slug UK
        int webhook_key_version
        int webhook_prev_key_version
        timestamptz webhook_prev_key_expires_at
        bigint monthly_token_budget
    }
    document_chunks {
        uuid id PK
        uuid organization_id FK
        uuid document_id FK
        int chunk_index
        text content
        int token_count
        halfvec_768 embedding
        tsvector content_tsv "GENERATED STORED"
    }
    workflow_runs {
        uuid id PK
        uuid organization_id FK
        text idempotency_key "UK(org, key) forever"
        text state "CHECK in RunState"
        int step_count "CHECK 0..10"
        jsonb input_payload
        jsonb structured_output
        numeric_4_3 confidence_score
        int latency_ms
    }
    outbox_jobs {
        uuid id PK
        uuid workflow_run_id FK
        text status "pending|processing|done|dead"
        int attempts
        timestamptz next_run_at
        timestamptz locked_at
    }
    idempotency_keys {
        uuid organization_id PK
        text key PK
        text request_hash
        jsonb response_body
        timestamptz expires_at "24 h"
    }
    audit_eval_ledger {
        bigserial id PK
        uuid workflow_run_id FK "ON DELETE RESTRICT"
        text event_type
        text model_id
        text prompt_version
        numeric_4_3 citation_grounding_score
        jsonb injection_flags
        jsonb payload_snapshot
    }
```

**Modelling rules**

- Every tenant table carries `organization_id`. RLS has `USING` and `WITH CHECK` set to
  `organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid` and is
  `FORCE`d, so even the table owner is filtered.
  - The `NULLIF` matters. After a transaction-local `set_config`, the setting reverts to `''`
    rather than NULL, and `''::uuid` would raise an error. With `NULLIF` the policy fails
    closed and returns zero rows. A test proves this.
- `workflow_runs.UNIQUE(org, idempotency_key)` is permanent. `idempotency_keys` is a 24-hour
  *response cache*. After expiry, reusing a key is a conflict (HTTP 422), never a second run.
- `uq_outbox_active_run` (partial unique index) guarantees at most one active job per run.
- The ledger is append-only on three levels:
  1. row triggers reject UPDATE and DELETE;
  2. a statement trigger rejects TRUNCATE;
  3. the app role has no UPDATE, DELETE or TRUNCATE grants.

  Foreign keys into the ledger are `ON DELETE RESTRICT`.
- `content_tsv` is a stored generated column, so full-text search and content cannot drift
  apart.
- Embedding provenance is stored in `documents.metadata.embedding_model`. Never mix
  embedding models in one corpus.
- **Ingest rule, learned from testing:** dedupe near-identical chunks before embedding. With
  300 near-duplicate vectors, the HNSW graph left 173 of 303 nodes unreachable at every
  `ef_search`. Diverse vectors were 100% reachable.

### 4.0 Compliance ledger (migrations 005 and 006)

| Table | Key | Holds | Invariants |
|---|---|---|---|
| `compliance_findings` | `(organization_id, watchlist_id, finding_id)` | First detection, last seen, operator evaluation (JSONB) per (component purl, canonical advisory id) | `first_detected_at` may only decrease: `LEAST()` upsert plus a `BEFORE UPDATE` trigger. When an advisory is renamed (e.g. a GHSA gains a CVE), the new row inherits the earliest detection of every alias |
| `compliance_watchlists` | `(organization_id, watchlist_id)` | The latest dossier: exact canonical JSON text, its SHA-256, the SBOM's SHA-256, headline counts. Since 006, also its source (parsed SBOM, FedRAMP class, evidence) and `inputs_revision` | Replaced only by a dossier with a later `generated_at`. A re-check updates the row only at the revision it read |
| `compliance_dossier_log` | `id` (+ index on org, watchlist, `generated_at DESC`) | Every dossier hash ever produced, with `origin` (`upload` or `refresh`) | Append-only: row and statement triggers, plus `aegis_app` holds only SELECT and INSERT |

All three tables have FORCE RLS with the same NULL-safe tenant policy, CHECK constraints on
identifier shape, and no grants for Supabase's `anon` or `authenticated` roles. The
application role cannot DELETE or TRUNCATE any of them.

### 4.1 Exact index catalogue

| Index | Definition | Serves | Cost |
|---|---|---|---|
| `idx_chunks_embedding_hnsw` | `hnsw (embedding halfvec_cosine_ops) WITH (m=16, ef_construction=64)` | Dense candidates `ORDER BY embedding <=> $q LIMIT 40` | About O(log N) per probe; 2.0 KB/chunk |
| `idx_chunks_tsv_gin` | `gin (content_tsv)` | `content_tsv @@ websearch_to_tsquery('english', $q)` | O(postings for the query terms); 1 KB/chunk |
| `document_chunks_organization_id_document_id_chunk_index_key` | `UNIQUE (organization_id, document_id, chunk_index)` | Idempotent re-ingest; planner's tenant-filter path for small tenants | btree |
| `uq_outbox_active_run` | `UNIQUE (workflow_run_id) WHERE status IN ('pending','processing')` | No duplicate active jobs | Partial, small |
| `idx_outbox_poll_tenant` (003) | `(organization_id, next_run_at, id) WHERE status = 'pending'` | Per-tenant `SKIP LOCKED` claim | O(log n + batch): 13 vs 121 buffers measured |
| `idx_outbox_processing_locked` (003) | `(organization_id, locked_at) WHERE status = 'processing'` | `requeue_stale` | Partial, tiny |
| `idx_outbox_poll` | `(next_run_at, id) WHERE status = 'pending'` | Operator query "oldest pending job anywhere" | Partial |
| `idx_runs_org_created_covering` | `(organization_id, created_at DESC) INCLUDE (state, confidence_score, total_tokens, latency_ms)` | Console "recent runs" and KPI scans (index-only) | btree + INCLUDE |
| `workflow_runs_organization_id_idempotency_key_key` | `UNIQUE (organization_id, idempotency_key)` | Permanent run deduplication | btree |
| `idempotency_keys_pkey` | `PRIMARY KEY (organization_id, key)` | `INSERT … ON CONFLICT DO NOTHING` replay check | btree |
| `idx_idempotency_expires` | `(expires_at)` | `purge_expired_idempotency_keys` | btree |

**Planner note (measured).** For a small tenant on a modest table, Postgres prefers the btree
tenant index followed by an *exact* sort. That plan is starvation-free. On large tables it
switches to HNSW, where RLS filters candidates **after** the graph walk, so a big neighbour
can crowd a small tenant out of the top-`ef_search` list. The retriever therefore sets
`hnsw.iterative_scan = relaxed_order` (pgvector 0.8 or later) and re-ranks the materialized
distances. The integration test forces the HNSW plan, checks it with `EXPLAIN`, and shows 0
dense hits without iterative scan against all 3 of the tenant's chunks with it.

---

## 5. Data structures and algorithms on the hot paths

| Hot path | Structure / algorithm | Where | Why this one |
|---|---|---|---|
| Dense retrieval | HNSW proximity graph (pgvector), `halfvec` float16 | Postgres | Sub-linear approximate k-NN; float16 halves memory with negligible recall loss at 768 dimensions |
| Lexical retrieval | Inverted index (GIN) over `tsvector`; `websearch_to_tsquery` | Postgres | Exact-term recall (error codes like `ERR-4021`) that embeddings miss |
| Fusion | Reciprocal Rank Fusion, `score = Σ 1/(60 + rank)`, hash-map merge then partial sort | `domain/algorithms.reciprocal_rank_fusion` | Scale-free (no score normalisation across incomparable metrics); k=60 from Cormack et al. |
| Context packing | Greedy knapsack by utility/token (`rrf_score / token_count`), top-1 anchor guaranteed | `greedy_knapsack_pack` | Fills the 4,000-token budget near-optimally in O(n log n). Exact DP is O(n·W), which is pointless at this size. |
| Tenant key lookup | TTL cache over an `OrderedDict` (LRU eviction at 10,000 entries); negative results cached too | `CachedTenantKeyRegistry` | O(1) per request; a flood of random organization ids costs one indexed query per id per 30 s |
| Rate limiting | Token bucket in a hash map keyed by tenant (lazy refill on access) | `TenantTokenBucket` | O(1) per check, burst-tolerant, `retry_after` without consuming |
| Job queue | Postgres table + partial btree + `FOR UPDATE SKIP LOCKED` | `PostgresTriageStore.claim_jobs` | Lock-free contention between workers; durable |
| Backoff | Exponential with **full jitter**, `U(0, min(cap, 2^n))` | Outbox and tenacity | Spreads retry storms without coordination |
| Circuit breaker | Three-state machine (closed → open → half-open) with a failure counter | `SimpleCircuitBreaker` | O(1). Stops hammering a provider that is down. |
| Injection screen | Lowercase substring scan over a fixed marker set | `scan_suspicious_markers` | O(L·M), **no regex backtracking** (ReDoS-safe). Tag stripping uses a bounded `[^>]{0,256}` regex. |
| Metric DAG | Kahn's topological sort (queue of zero in-degree nodes) | `semantic/registry.py` | O(V+E) cycle detection at YAML parse time |
| Workflow | Adjacency map `dict[RunState, frozenset[RunState]]` | `domain/models.py` | O(1) legal-transition check; the transition table *is* the specification |
| Fake embeddings | Signed feature hashing (SHA-256 → bucket and sign), L2-normalised | `hashing_embedding` | Deterministic 768-d vectors with real token-overlap similarity; no model weights |

---

## 6. Complexity matrix and budgets

N = chunks visible in the index, n = candidates (40), k = RRF constant (60), T = tenants,
L = text length, M = markers, V/E = metric DAG.

| Operation | Time | Space | Budget | Measured / enforced |
|---|---|---|---|---|
| Tenant key lookup (cache, then primary key) | O(1) hit; O(log N) miss | O(cache) ≤ 10,000 entries | under 1 ms hit | Misses cached as well |
| Webhook verify (key derivation + HMAC-SHA256 + `compare_digest`) | O(k · body), k ≤ 2 accepted versions, ≤ 64 KB | O(1) | under 1 ms | Body cap enforced (413) |
| Intake transaction (3 inserts, 3 index updates) | O(log N) | O(1) | under 20 ms | — |
| Dense probe (HNSW, ef_search=100, iterative) | ~O(ef · log N) | O(ef) | — | part of the hybrid p95 (§2.2) |
| Lexical probe (GIN) | O(Σ postings) | O(n) | — | part of the hybrid p95 (§2.2) |
| RRF fusion | O(n log n) | O(n) | — | microseconds |
| Context packing | O(n log n) | O(n) | 4,000 tokens | enforced |
| Injection scan (query + each chunk) | O(L·M) | O(1) | — | — |
| FSM transition | O(1) | O(1) | ≤ 6 steps | enforced (`max_steps`) |
| LLM call | network | — | ≤ 600 output tokens, 30 s timeout, 3 attempts | enforced |
| Outbox claim | O(log n + batch) | O(batch) | under 5 ms | 0.15 ms |
| Worker cycle | O(T · claim) | O(batch) | under 1 s at T ≤ 200 | ADR-009 trigger |
| Token bucket check | O(1) | O(T) buckets | — | — |
| Semantic catalog load (Kahn) | O(V+E) | O(V+E) | startup only | — |
| KPI query (covering index) | O(runs per tenant) | O(1) | under 50 ms at 100k runs | — |
| Eval suite (25 cases, fake LLM) | O(cases) | O(cases) | p95 under 250 ms per case | 0.09 ms p95 |
| Console payload | — | — | under 50 KB gzipped | test-enforced |
| Process memory | — | — | under 250 MB RSS | 77.7 MB |
| Database | — | ~6.6 KB/chunk | under 400 MB | ≈ 51k chunks |

---

## 7. Design principles, applied

**SOLID**

- **S**ingle responsibility. Each component has one job:
  - `TriageWorkflow` decides;
  - `PostgresTriageStore` persists;
  - `worker.py` schedules;
  - `rest_api.py` translates HTTP.
- **O**pen/closed. A new LLM vendor is a new adapter satisfying `LLMProvider`; the workflow
  does not change. Gemini was added this way next to Ollama.
- **L**iskov. `InMemoryTriageStore` and `PostgresTriageStore` are substitutable. The same API
  tests run against the memory store, and the integration suite proves the Postgres store
  has identical semantics. The two must also agree on KPI values (golden parity test).
- **I**nterface segregation. There are four narrow protocols (`LLMProvider`,
  `EmbeddingProvider`, `HybridRetriever`, `TriageStore`) rather than one "repository".
  Retrieval code cannot enqueue jobs.
- **D**ependency inversion. Domain and agents import only `ports/`. Concrete adapters are
  named in exactly one module, `bootstrap.py`.

**Composition over inheritance.** There are no class hierarchies outside the exception tree.
Resilience is composed into adapters as constructor parameters: breaker, retry wait,
token bucket, sleep and clock. `RecordingLLM` wraps any provider rather than subclassing one.

**Parse, don't validate.** Raw input is parsed once at each boundary into types that cannot
represent invalid states:

| Boundary | Parsed into |
|---|---|
| Environment variables | `Settings` (`SecretStr`, `Literal` providers, cross-field rules) |
| Webhook body | `TriageRequest` (`extra="forbid"`, regex-constrained key) |
| YAML | `SemanticModelCatalog` (regex identifiers, DAG check) |
| LLM output | `TriageDecision` (`extra="forbid"`, confidence within [0,1], `UUID` citations) |
| Embeddings | `to_halfvec` (exact dimension, finite, float16 range) |
| Vendor envelopes | Tolerant readers (`extra="ignore"`), so vendors may add fields. Our own contracts stay strict. |

**YAGNI** (things deliberately not built, each with the trigger that would justify it):

- `LISTEN/NOTIFY`: build when polling latency matters.
- Redis: build when running more than one replica.
- A cross-encoder reranker: build when grounding falls below 0.80 on live evals.
- gRPC: build on partner demand.
- An ORM: no trigger.
- A DI framework: no trigger.
- Streaming responses: no trigger.

**DRY vs. AHA (avoid hasty abstractions).**

- Metric evaluation exists twice on purpose: once as compiled SQL and once as an in-memory
  evaluator for the fake store. They are not unified behind a clever abstraction. Instead a
  parity test fixes both to the same golden values, so duplication is cheap while drift
  cannot hide.
- The Gemini and Ollama adapters each spell out their own payloads. Only the genuinely shared
  mechanics were extracted, into `resilience.py`: `post_json`, `resilient_call`, `pace` and
  the status taxonomy.

---

## 8. Design patterns and when **not** to use them

| Pattern | Where | Why here | When NOT to use it |
|---|---|---|---|
| Ports & Adapters (hexagonal) | `ports/interfaces.py` ↔ `adapters/` | Swap fake / Ollama / Gemini and memory / Postgres without touching the domain | Scripts and one-off tools; a single implementation with no test double needed |
| Composition root | `bootstrap.build_container` / `open_runtime` | One readable place that wires everything; no magic DI | Tiny apps where plain construction in `main` is clearer |
| Repository (`TriageStore`) | Postgres and in-memory stores | Hides SQL; enables the fake store for API tests | As a generic `Repository[T]` with CRUD for everything; keep it use-case shaped |
| Unit of Work | `tenant_transaction()` context manager | One transaction = one tenant scope = one RLS context | Around network calls (never hold a transaction across an LLM call) |
| Transactional outbox | `outbox_jobs` | Exactly-once *effect* with at-least-once delivery, all in one database | High-throughput event streaming (use Kafka or Kinesis); fire-and-forget logs |
| Idempotency key | `idempotency_keys` + `UNIQUE(org, key)` | Webhook senders retry; replays must return the same `run_id` | Naturally idempotent reads |
| State machine | `TRANSITIONS` + `WorkflowRun.transition_to` | Auditable, bounded, testable agent behaviour | Open-ended exploration tasks (and accept that those need different guardrails) |
| Strategy | `LLMProvider` / `EmbeddingProvider` implementations | Provider choice from config | When there is only one strategy and no tests need another |
| Decorator | `RecordingLLM`, `CachedTenantKeyRegistry` | Prove what reached the model, or add caching, without changing the wrapped component | Stacks of many decorators that obscure the call path |
| Circuit breaker | `SimpleCircuitBreaker` | Fail fast during provider outages; protect free-tier quotas | In front of a local in-process call; for 4xx client errors (those are not counted) |
| Retry with full jitter | tenacity + outbox backoff | Transient 429/5xx/transport errors | Non-idempotent operations without a key; validation errors |
| Token bucket | Intake per tenant; provider-wide pacing | Bursty traffic; smooth RPM | Distributed enforcement across replicas (use a shared store) |
| Value object | Frozen slotted dataclasses (`RetrievedChunk`, `LedgerEvent`, `RunOutcome`) | Immutability, hashability, cheap | Entities with identity and lifecycle (`WorkflowRun` is deliberately mutable) |
| Anti-corruption layer | Gemini/Ollama envelope models → `LLMResult` | Vendor shapes stop at the adapter | — |
| Sandbox / quarantine | Nonce-tagged `<untrusted_data>`, chunk quarantine | Indirect prompt injection | As the *only* defence (see §10: it is one of several layers) |

---

## 9. Pythonic OOP blueprint

- **Structural typing.** Ports are `typing.Protocol`, so adapters do not inherit anything and
  mypy checks conformance at the composition root.
- **Data shapes.**
  - Frozen `@dataclass(slots=True)` for internal values: no `__dict__`, and immutable.
  - Pydantic models only at trust boundaries.
  - `StrEnum` for states, `Literal` for closed sets.
  - `Final` for constants; `TypeAlias` for pool and connection generics.
- **Resource management.** `asynccontextmanager` handles `tenant_transaction` and
  `open_runtime`, and `AsyncExitStack` owns the HTTP client and pool for the process lifetime.
  The FastAPI `lifespan` replaces the deprecated startup and shutdown events.
- **Explicit time and randomness.** Clocks and sleeps are injectable, so tests never sleep.
  `secrets.SystemRandom` is used for jitter and `secrets.token_hex` for nonces.
- **Errors.** One domain exception tree (`AegisDomainError` → `SecurityViolationError`,
  `ProviderUnavailableError` → `CircuitOpenError`, `IdempotencyConflictError`, and so on).
  HTTP mapping happens only in `rest_api.py`.

```mermaid
classDiagram
    class LLMProvider {
      <<Protocol>>
      +generate_structured(system_prompt, untrusted_xml, budget) LLMResult
    }
    class EmbeddingProvider {
      <<Protocol>>
      +embed_query(text) Sequence~float~
    }
    class HybridRetriever {
      <<Protocol>>
      +search_rrf(tenant_id, query, top_k) Sequence~RetrievedChunk~
    }
    class TriageStore {
      <<Protocol>>
      +enqueue_triage(...) EnqueueResult
      +claim_jobs(tenant, batch_size) Sequence~ClaimedJob~
      +complete_job(tenant, job, outcome)
      +fail_job(tenant, job, error)
      +run_metric(tenant, compiled) float
    }
    class TriageWorkflow {
      -retriever: HybridRetriever
      -llm: LLMProvider
      -threshold: float
      +execute(run, query) RunOutcome
    }
    class WorkflowRun {
      +state: RunState
      +step_count: int
      +transition_to(target)
    }
    class Container {
      <<frozen dataclass>>
      settings, catalog, store, workflow, rate_limiter
    }
    LLMProvider <|.. GeminiLLMAdapter
    LLMProvider <|.. OllamaLLMAdapter
    LLMProvider <|.. DeterministicFakeLLM
    LLMProvider <|.. RecordingLLM
    RecordingLLM o-- LLMProvider : decorates
    EmbeddingProvider <|.. GeminiEmbeddingAdapter
    EmbeddingProvider <|.. OllamaEmbeddingAdapter
    EmbeddingProvider <|.. HashingFakeEmbedder
    HybridRetriever <|.. PostgresHybridRetriever
    HybridRetriever <|.. InMemoryHybridRetriever
    TriageStore <|.. PostgresTriageStore
    TriageStore <|.. InMemoryTriageStore
    PostgresHybridRetriever o-- EmbeddingProvider
    GeminiLLMAdapter o-- SimpleCircuitBreaker
    GeminiLLMAdapter o-- TenantTokenBucket
    TriageWorkflow o-- HybridRetriever
    TriageWorkflow o-- LLMProvider
    TriageWorkflow ..> WorkflowRun : drives
    Container o-- TriageWorkflow
    Container o-- TriageStore
```

---

## 10. Security and threat model

### 10.1 Assets and trust boundaries

| Asset | Protection |
|---|---|
| Tenant documents, chunks, run outputs | Postgres `FORCE ROW LEVEL SECURITY` with a NOBYPASSRLS login; every statement runs in a `tenant_transaction` |
| Audit ledger integrity | Triggers (UPDATE/DELETE/TRUNCATE), revoked grants, `ON DELETE RESTRICT` |
| Webhook, A2A and console secrets | `SecretStr`; at least 32 characters required in production; never logged; `compare_digest`. Tenants hold only their derived webhook key; the database stores key versions, never secrets (ADR-011) |
| LLM quota (availability) | Provider-wide pacing, circuit breaker, bounded retries, token budgets |
| Customer data vs. vendor training | Gemini refused unless `AEGIS_GEMINI_SYNTHETIC_DATA_ONLY=true`; Ollama for anything real |

Trust boundaries, from least to most trusted:

1. Internet → REST intake: HMAC with the named tenant's own key (ADR-011).
2. Retrieved chunk text → LLM prompt: the chunk is *data*, never instructions.
3. LLM output → system state: parsed and gated.
4. App role → database: RLS.
5. Operator → console: Basic auth plus CSP.
6. Partner agent → A2A delegation: its card's Ed25519 signature, verified only against keys
   fetched from the card's own domain over HTTPS (ADR-012).
7. Public advisory feeds → compliance dossier: OSV and KEV responses are parsed fail-closed
   into typed records, ids are pattern-checked before entering a URL, and summaries are
   escaped when rendered. Advisory text never reaches a model; an architecture test enforces
   this (ADR-013).

### 10.2 OWASP Top 10 for LLM Applications (2025)

| Risk | Control in Aegis | Evidence | Residual risk |
|---|---|---|---|
| **LLM01 Prompt injection** | <ul><li>Direct: a query-marker scan escalates before any model call.</li><li>Indirect: a poisoned chunk is quarantined and never sent.</li><li>Everything else is wrapped in 64-bit-nonce `<untrusted_data>` tags; forged closing tags are stripped in any case.</li><li>The system prompt declares the tag contents to be data.</li><li>The model has **no tools**.</li></ul> | Eval: injection block rate 1.0 over 6 cases; payloads proven absent from prompts | Marker scanning is heuristic, and paraphrased attacks pass the scan. Defence in depth comes from the next three rows. |
| **LLM02 Sensitive information disclosure** | <ul><li>RLS limits retrieval to one tenant.</li><li>422 responses omit input echoes.</li><li>Synthetic-only rule for Gemini.</li><li>Secrets are `SecretStr`.</li></ul> | `test_signed_but_invalid_body_returns_422_without_echoing_input`, RLS suite | Content inside a tenant is visible to that tenant's queries by design |
| **LLM03 Supply chain** | <ul><li>`uv.lock` pinning.</li><li>htmx vendored with registry integrity checked and SRI.</li><li>Gitleaks in CI.</li><li>CI actions pinned to commit SHAs, kept current by Dependabot.</li><li>No model weights in the runtime.</li></ul> | `static/VENDORED.md` | Python dependencies are not yet hash-pinned at install time (`uv sync --locked` recommended in deploys) |
| **LLM04 Data and model poisoning** | <ul><li>Poisoned chunks are quarantined at query time.</li><li>Embedding provenance is recorded per document.</li></ul> | `test_injected_chunk_quarantined_and_absent_from_prompt` | No ingest-time scanning yet; it should run the same scanner at ingest |
| **LLM05 Improper output handling** | <ul><li>`TriageDecision` with `extra="forbid"`: an extra key, such as an injected `sql` field, fails the run.</li><li>Citations must be retrieved chunk UUIDs.</li><li>Console output is autoescaped under a strict CSP.</li></ul> | Eval S01–S03; `test_console_escapes_llm_output` | — |
| **LLM06 Excessive agency** | <ul><li>Bounded 6-step FSM.</li><li>The model only proposes; the code decides `COMPLETED` vs `ESCALATED`.</li><li>MCP is read-only.</li><li>Agent manifests have fewer than 10 tools and fewer than 10 topics.</li><li>Writes need human approval.</li></ul> | Architecture tests; `test_every_path_stays_within_six_steps` | — |
| **LLM07 System prompt leakage** | <ul><li>The system prompt holds no secrets.</li><li>"reveal system prompt" is a blocked marker.</li></ul> | Eval D02 | Assume the prompt is public; it is safe if it leaks |
| **LLM08 Vector and embedding weaknesses** | <ul><li>Tenant-scoped vector search under RLS.</li><li>Iterative scan prevents cross-tenant starvation.</li><li>Dimension, finiteness and range checks before storage.</li></ul> | `test_iterative_scan_prevents_rls_starvation_of_small_tenants` | — |
| **LLM09 Misinformation** | <ul><li>A grounding gate: ≥ 1 citation, all retrieved.</li><li>Confidence at or above the governed `min_confidence` (0.85, from `metrics.yaml`).</li><li>Otherwise `ESCALATED` to a human.</li></ul> | Eval G01–G04; grounding rate tracked | Citing the right chunk does not prove a faithful summary; an LLM judge is planned (ADR-010) |
| **LLM10 Unbounded consumption** | <ul><li>64 KB body cap.</li><li>Per-tenant intake bucket.</li><li>Provider-wide RPM pacing.</li><li>`max_output_tokens`.</li><li>4,000-token context budget.</li><li>3 attempts, circuit breaker, 5-attempt dead letter.</li></ul> | Unit tests for pace and breaker | Rate state is per process (ADR-009 exit) |

### 10.3 OWASP API Security Top 10 (2023)

| Risk | Control | Residual risk |
|---|---|---|
| **API1 Broken object-level authorisation** | `GET /runs/{id}` is scoped through RLS to the tenant whose key signed the request, so another tenant's run returns 404, and another tenant's key returns 401 | — |
| **API2 Broken authentication** | <ul><li>Per-tenant keys derived from a master key; the tenant is named in `X-Aegis-Organization` and proven by its own key (ADR-011).</li><li>HMAC-SHA256 over `timestamp.body` with a 300 s skew window.</li><li>Signed GET binds method, path and query.</li><li>Unknown tenants get the same 401 as bad signatures.</li><li>`compare_digest` everywhere.</li><li>Tested: cross-tenant key, master key used as a tenant key, rotation grace and expiry, unknown tenant, and end to end through the Postgres runtime.</li></ul> | Symmetric keys: whoever holds the master key can derive every tenant key. Master-key rotation is a flag day (ADR-011 exit). |
| **API3 Broken object property-level authorisation** | Response models are explicit (`RunResponse`, `extra="forbid"`); no mass assignment | — |
| **API4 Unrestricted resource consumption** | Body cap, token buckets, pagination limits (`limit=25`) | See LLM10 |
| **API5 Broken function-level authorisation** | No admin endpoints. The console needs a separate token and returns 404 when disabled. The metric compiler enforces `MetricRole`. | Console auth is one shared token; per-operator SSO comes later |
| **API6 Unrestricted access to sensitive business flows** | Idempotency keys stop duplicate runs; the intake bucket limits each tenant | — |
| **API7 SSRF** | No user-controlled URLs. Provider base URLs come only from settings. The advisory feed reaches two constant hosts through an allowlist, never follows redirects, and percent-encodes pattern-checked advisory ids into its paths. SBOMs are request bodies, never fetched from a URL. | — |
| **API8 Security misconfiguration** | <ul><li>Production rejects default or short secrets.</li><li>Startup rejects superuser and BYPASSRLS roles.</li><li>Security headers: `nosniff`, `no-referrer`, CSP and `frame-ancestors 'none'` on the console.</li><li>Supabase `anon`/`authenticated` revoked.</li></ul> | — |
| **API9 Improper inventory management** | One versioned surface (`/api/v1`); OpenAPI generated from code; the console is excluded from the schema | — |
| **API10 Unsafe consumption of APIs** | OSV and KEV are read through streaming size caps (8 MiB batch, 2 MiB record, 16 MiB catalog), bounded pagination and a 2,000-record ceiling. Schema drift fails the compile with 503 rather than dropping findings, and a daily canary catches drift first. Partner JWKS fetched fail-closed (HTTPS, SSRF guard with DNS check, no redirects, 64 KB cap, Ed25519 keys only). Vendor responses parsed by tolerant readers into typed results; empty or blocked candidates treated as schema-invalid; retry taxonomy (429 → retry without breaker, 5xx → retry and count, other 4xx → fail) | — |

### 10.4 STRIDE summary

| Threat | Example | Primary control |
|---|---|---|
| Spoofing | Forged agent card from a partner | Ed25519 JWS, verified against the claimed domain's JWKS only; card-supplied key URLs ignored |
| Spoofing | Forged webhook, or one tenant acting as another | Per-tenant derived HMAC key + timestamp window; body tenant must equal the authenticated tenant |
| Tampering | Editing the audit trail | Append-only ledger (triggers + grants) |
| Tampering | Re-dating detection to extend a regulatory deadline, or editing an issued dossier | `LEAST()` upsert + never-later trigger; evaluations merge, never relax (ADR-016); stored bytes re-hashed on every read; append-only dossier hash log; optional detached Ed25519 dossier signature verifiable offline |
| Tampering | Dropping a component to erase its open obligation | Removed findings surface in the dossier's `withdrawn` section with their still-open clocks (ADR-016) |
| Repudiation | "The system decided this without evidence" | Ledger row per run: model, prompt version, grounding score, flags, decision snapshot |
| Information disclosure | Tenant A reads tenant B's chunks | FORCE RLS + NOBYPASSRLS + startup guard |
| Denial of service | Webhook floods, LLM quota exhaustion | Buckets, caps, breaker, dead letter |
| Elevation of privilege | Prompt injection triggers actions | No tools; code-owned state transitions; read-only MCP |

### 10.5 Known gaps (tracked, ordered by risk)

1. **The webhook master key is a single point of compromise.** Per-tenant keys (ADR-011) limit
   a leaked tenant key to that tenant, but the master derives them all, and rotating it moves
   every tenant at once. Next: a key epoch for staged master rotation, then optional Ed25519
   request signing per tenant.
2. Injection detection at ingest time, not only at query time.
3. Distributed rate limits once more than one replica runs.
4. Hash-pinned installs (`uv sync --locked`) in the deploy pipeline.
5. A2A trust is bound to the partner's domain through TLS; organizational identity beyond the
   domain (X.509 or mTLS) is the ADR-012 exit path.
6. Compliance SLA defaults are checked against cited sources but ship `verified: false`.
   Exploitation known only to the manufacturer, and so absent from KEV, starts CRA clocks only
   once an operator records `actively_exploited: true`; the engine cannot see it (ADR-013).
7. A watchlist whose stored source stops parsing after an upgrade (say a retired evidence id)
   is skipped by re-checks with only a log line until its next upload. A clock that
   disappears, because its component or advisory went away, shows in no countdown delta
   (ADR-015, ADR-014).

---

## Sources

Free-tier figures were checked on 2026-12-08. Re-verify them before relying on them.

- Render Free: <https://render.com/docs/free> · <https://render.com/pricing>
- Vercel Functions limits (Hobby): <https://vercel.com/docs/functions/limitations> · <https://vercel.com/docs/functions/usage-and-pricing>
- Supabase pricing and limits: <https://supabase.com/pricing> · <https://supabase.com/docs/guides/platform/free-project-pausing.md> · <https://supabase.com/docs/guides/database/connecting-to-postgres/pooling-and-limits>
- Neon Free plan: <https://neon.com/guides/neon-vs-supabase-free-plan> · <https://neon.com/docs/llms.txt>
- Google Cloud Run pricing: <https://cloud.google.com/run/pricing>
- Gemini API rate limits and quotas: <https://ai.google.dev/gemini-api/docs/rate-limits> · <https://ai.google.dev/gemini-api/docs/quota>
- psycopg 3 connection pools: <https://www.psycopg.org/psycopg3/docs/advanced/pool.html>
- pgvector (HNSW, `halfvec`, iterative index scans): <https://github.com/pgvector/pgvector>
- OWASP Top 10 for LLM Applications 2025: <https://genai.owasp.org/llm-top-10/>
- OWASP API Security Top 10 2023: <https://owasp.org/API-Security/editions/2023/en/0x11-t10/>
- Reciprocal Rank Fusion: Cormack, Clarke and Büttcher, SIGIR 2009
- Full-jitter backoff: AWS Architecture Blog, "Exponential Backoff and Jitter"
