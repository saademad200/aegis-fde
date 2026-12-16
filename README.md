# Aegis-FDE

**A free, working starter kit for multi-tenant RAG backends.** Postgres row-level security
keeps each tenant's documents apart, every answer cites the passage it came from, and a
question the documents can't answer goes to a person. Ticket triage is the worked example.

[![CI](https://github.com/saademad200/aegis-fde/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/saademad200/aegis-fde/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Postgres](https://img.shields.io/badge/PostgreSQL-17%20%2B%20pgvector%200.8-336791)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

It is for engineers building retrieval over each customer's own documents who want the
database itself to keep tenants apart. It runs offline with no API key. Postgres in Docker
adds row-level security, and Ollama adds a local model.

## Try it

You need [uv](https://docs.astral.sh/uv/). It downloads Python 3.11 or later if you don't
have it.

```bash
git clone https://github.com/saademad200/aegis-fde.git
cd aegis-fde
uv run scripts/quickstart.py
```

The quick start runs the API in memory and loads documents for two invented tenants, Quorwell
Clinics and Vantry Freight. It asks both the same question, asks one a question its documents
can't answer, tries to cross the boundary between them, and sends a prompt injection. Each of
its eight checks prints as it runs. This is the third step:

```text
[3] Ask both tenants the same question
  Q: "What is the acknowledgement deadline for a P1 incident?"
  quorwell-clinics   COMPLETED  term coverage 1.00 (a heuristic, not a probability)
    No model wrote this answer; it quotes the best-matching passage: "P1 incidents: the
      acknowledgement deadline is 15 minutes, at any hour of the day."
    cited: Incident response policy, chunk 2
    ok    quorwell-clinics answered from its own documents (15 minutes)
  vantry-freight     COMPLETED  term coverage 1.00 (a heuristic, not a probability)
    No model wrote this answer; it quotes the best-matching passage: "P1 incidents: the
      acknowledgement deadline is 1 hour, around the clock."
    cited: Operations handbook, chunk 2
    ok    vantry-freight answered from its own documents (1 hour)
  Retrieval in offline mode is word matching, not meaning. --model ollama uses a local
    embedding model instead.

  Q: "How many vacation days do new staff get?"
  quorwell-clinics   ESCALATED  term coverage 0.20 (a heuristic, not a probability)
    Not answered: term coverage 0.20 is below the 0.85 threshold, so the question goes to a
      person.
    ok    nothing in the documents answers it, so the run escalates to a person
```

From a fresh clone with an empty uv cache, the three commands took 49.4 s. `uv run` was
46.5 s of that, including downloading CPython 3.14.3 and every dependency. Installing uv
isn't counted, and download speed changes the total: a run on 15 December took 55.4 s.
(Measured on 16 December 2026 at commit 0a584c6 with uv 0.11.3, on a laptop with an Intel
i7-13620H running Ubuntu 22.04.)
On a warm cache, the quick start reports its eight checks done in under a second.

![The operator console's Operations tab: four metric tiles, a table of recent runs with each question, its cited answer or the reason it went to a person, a term-coverage bar against the 0.85 threshold, and the eval harness tiles](docs/images/console-operations.png)

*The console's Operations tab after `uv run scripts/quickstart.py --serve` and
`uv run pytest tests/evals`. The eval tiles come from scripted outputs, and the page says so.*

Then try:

| Command | What it adds |
|---|---|
| `docker compose up -d && uv run scripts/quickstart.py --postgres` | Postgres 17 and pgvector, with row-level security checked in SQL (14 checks) |
| `uv run scripts/quickstart.py --docs ./my-docs --ask "..."` | Your own Markdown, text or PDF files |
| `uv run scripts/quickstart.py --model ollama` | A local model and local embeddings through [Ollama](https://ollama.com) (`qwen2.5:7b` and `nomic-embed-text`, pulled first) |
| `uv run scripts/quickstart.py --serve` | Keeps the API and the operator console running, and prints the console's URLs and password |

## Evidence

**Tenant isolation.** With `--postgres`, the quick start connects as the app role, the same
`NOBYPASSRLS` login the server uses, and checks that:

- each tenant sees its own 10 chunks and none of the other's;
- a query with no tenant set returns no chunks;
- an insert for another tenant is rejected by row-level security;
- rewriting the audit ledger is refused.

Over the API, one tenant's key gets 404 for another tenant's run, and 401 when it signs as that
tenant.

**Cite or escalate.** A run completes only if every chunk its answer cites was retrieved for it
and its score is at least the 0.85 threshold set in `config/semantic/metrics.yaml`. Otherwise
it escalates to a person, or fails if the model's output doesn't match the schema. With
Postgres, each finished run is also written to an append-only ledger. Offline, the answerer
quotes the best-matching passage, and its score is term coverage: the share of the question's
content words found in that passage. It is a heuristic, not a probability. Offline retrieval
only matches words; `--model ollama` swaps in an embedding model.

**Prompt injection.** The question and each retrieved passage are scanned for known injection
phrases. A flagged question escalates before retrieval, and a flagged passage is kept away
from the model. Vantry Freight's documents contain one planted line, and the quick start
checks that it reaches no prompt. **The scan is heuristic, so a paraphrased attack passes
it.** The other layers still apply: retrieved text is wrapped as untrusted data, the model has
no tools, its output must match a strict schema, and an answer must cite what was retrieved.

**Evals.** `uv run pytest tests/evals` runs 25 synthetic cases through the production workflow
with scripted model outputs. It checks how the pipeline handles good and bad outputs; it does
not score answers. A live run against `qwen2.5:7b` through Ollama covered 22 of the cases,
three times on 15 December 2026, with no prompt tuning. Every run passed all three gates:
injection blocking, schema validity and grounding. Per case, outcomes vary between runs,
because each prompt carries fresh random tags around the question and passages. Over 6 calls
per triage case on 16 December, 61 of 72 calls ended in the expected state. Eight cases
completed every time; T02, T04, T07 and T11 escalated in 3, 3, 4 and 1 of their 6 calls,
where the suite expects an answer. Every call cited the right passage. Results and scope
limits are in [eval_live_ollama.json](docs/benchmarks/eval_live_ollama.json) and
[eval_live_ollama_rates.json](docs/benchmarks/eval_live_ollama_rates.json).

**Footprint.** `scripts/measure_footprint.py` ran three times on 16 December 2026, on the same
laptop with Postgres 17.8 and pgvector 0.8.1 in Docker. The API process used 77.7 MB of
resident memory after startup. Each stored chunk took 6,559 bytes, so about 51,000 chunks fit
a 400 MB database with 20% held back for runs, the outbox, the ledger and bloat. Hybrid query
p95 over 5,000 synthetic chunks was 6.75, 7.37 and 8.66 ms.
[footprint.json](docs/benchmarks/footprint.json) holds the first run.

**CI.** Every push and pull request runs ruff, `mypy --strict`, the test suite on Python 3.11
and 3.14, the integration suite against a pgvector service container, and Gitleaks.

## How it works

```text
POST /api/v1/triage  ──HMAC──▶  202 {run_id}           (durable: outbox row in the same tx)
        │
        ▼  worker (SKIP LOCKED, per tenant, no tx across LLM calls)
  guardrails ─▶ hybrid RAG (HNSW halfvec + tsvector, RRF k=60) ─▶ LLM (JSON) ─▶ schema gate
        │                                                                          │
        └──────── ESCALATED ◀── injection / no context / ungrounded / low confidence ┘
                                         COMPLETED ◀── cited ⊆ retrieved ∧ conf ≥ 0.85
```

| Concern | Approach |
|---|---|
| **Tenant isolation** | PostgreSQL `FORCE ROW LEVEL SECURITY` on every tenant table. Every statement runs in a transaction that first calls `set_config('app.current_org_id', …, true)`. The service refuses to start as a superuser or `BYPASSRLS` role. |
| **Retrieval** | One Postgres database: `halfvec(768)` embeddings in an HNSW index and a `tsvector` GIN index, fused with reciprocal rank fusion (k=60). Ingest splits Markdown at headings, skips unchanged files and replaces changed ones. |
| **No lost webhooks** | A transactional outbox and idempotency keys: replays return the same `run_id`. Retries use full-jitter backoff, failing jobs are dead-lettered, and stale locks are recovered. |
| **Prompt injection** | Query and chunks are wrapped in nonce-tagged `<untrusted_data>`. Flagged chunks are quarantined before the model sees them. The model has no tools. Its output is parsed with `extra="forbid"`. |
| **Governed metrics** | Metrics are declared in YAML, validated (Pydantic and a Kahn DAG check), and compiled to parameterised, tenant-scoped SQL. A golden test proves SQL and in-memory results agree. |
| **Bounded agents** | A deterministic state machine with at most 6 steps. Agent manifests have fewer than 10 tools and topics, enforced by tests. MCP access is read-only. |

The full design is in **[docs/SYSTEM_DESIGN.md](docs/SYSTEM_DESIGN.md)**: architecture and
economics, the data model and its indexes, algorithms and their complexity budget, and the
threat model against the OWASP LLM and API Top 10. Decision records are in
[docs/adr/](docs/adr/).

## Make it yours

The kit runs end to end, but it is a starting point.
**[docs/CUSTOMISING.md](docs/CUSTOMISING.md)** covers what you'll need to change, one area
at a time:

- documents and chunking;
- embeddings and model choice;
- authentication and tenant onboarding;
- deployment and secrets;
- evaluation on real questions;
- scaling past one process.

Each section says what the kit does today, where in the code to change it, what a production
version usually needs, and roughly how big the job is.

To load documents into a tenant on Postgres outside the quick start:

```bash
uv run scripts/ingest.py --tenant my-company --admin-url <superuser dsn> ./docs
```

`--admin-url` creates the tenant if it doesn't exist. The documents are written as the app role
in `AEGIS_DATABASE_URL`, so row-level security scopes every write. Run it again after editing
files: unchanged documents are skipped and changed ones are replaced.

## Need this fitted to your product?

The kit is free under the MIT licence. If you want it fitted to your product, with your
documents, sign-in and hosting, I take on that work. Details are at
**[work with me](https://saademad200.github.io/work-with-me/)**.

## Reference

### Models

| Provider | Settings | Use for |
|---|---|---|
| Offline (default) | `AEGIS_LLM_PROVIDER=extractive` | Trying the kit. No model: answers quote the best-matching passage. |
| Ollama (local) | `AEGIS_LLM_PROVIDER=ollama`, `AEGIS_EMBEDDING_PROVIDER=ollama` (`qwen2.5:7b`, `nomic-embed-text`) | Anything resembling real data; it never leaves your machine |
| Gemini free tier | `AEGIS_LLM_PROVIDER=gemini`, `AEGIS_GEMINI_API_KEY=…`, `AEGIS_GEMINI_SYNTHETIC_DATA_ONLY=true` | Synthetic data only. Free-tier prompts may be used by the vendor, and the service refuses to start without the explicit acknowledgement. |

Embeddings must come from the same model at ingest and at query time, so re-ingest after
changing `AEGIS_EMBEDDING_PROVIDER`. The live eval runs with
`AEGIS_EVAL_LIVE=1 AEGIS_OLLAMA_MODEL=qwen2.5:7b uv run pytest tests/evals -m live_llm`.

### Operator console

Set `AEGIS_CONSOLE_TOKEN` and open `/console/<organization_id>`; any username works, with the
token as the password. (`quickstart.py --serve` sets one and prints it.) The **Operations**
tab shows the tenant's metrics, its recent runs with their citations or escalation reasons,
and the latest eval scorecard. The **Compliance** tab belongs to the optional
[compliance module](docs/compliance.md). The console is server-rendered (Jinja2 and vendored
htmx), works without JavaScript, stays under 50 KB gzipped and runs under a strict CSP.
Without a token it returns 404.

### API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/triage` | Tenant HMAC over `timestamp.body` | Enqueue a triage run → `202 {run_id, state}`; replays return the same run with `Idempotent-Replayed: true` |
| `GET` | `/api/v1/runs/{run_id}?organization_id=` | Tenant HMAC over `GET {path}?{query}` | Run state, decision and citations (tenant-scoped; another tenant's run is 404) |
| `GET` | `/api/v1/semantic/metrics/{name}/sql` | — | Compiled, parameterised SQL for a governed metric |
| `GET` | `/.well-known/agent-card.json` | — | A2A agent card, Ed25519 JWS-signed ([ADR-012](docs/adr/012-ed25519-agent-cards.md)) |
| `GET` | `/.well-known/jwks.json` | — | Public keys that verify the agent card (current and retired) |
| `GET` | `/health` | — | Liveness, storage backend |
| `GET` | `/console/{organization_id}` | Basic (console token) | Operator console |

The compliance endpoints are listed in [docs/compliance.md](docs/compliance.md#api).

Every tenant signs with **its own key** (`whsec_...`), derived from the server's master key
([ADR-011](docs/adr/011-per-tenant-webhook-keys.md)), so one tenant's key can never act for
another. Headers:

- `X-Aegis-Organization: <organization uuid>` (on `POST`; on `GET` the signed
  `organization_id` query parameter names the tenant);
- `X-Aegis-Timestamp`: Unix seconds, ±300 s;
- `X-Aegis-Signature: v1=<hex HMAC-SHA256(tenant key, "{timestamp}.{body}")>`.

`scripts/send_triage.py` is a complete client. Operators issue and rotate keys with
`scripts/tenant_key.py`; after `rotate`, the previous key stays valid for the grace window
(24 h by default):

```bash
uv run python scripts/tenant_key.py show   --org <uuid> --admin-url <superuser dsn>
uv run python scripts/tenant_key.py rotate --org <uuid> --admin-url <superuser dsn> --grace-hours 24
```

| Status | Meaning |
|---|---|
| `401` | Missing or invalid signature, or an unknown tenant (indistinguishable). Checked **before** the body is parsed. |
| `403` | Body `organization_id` differs from the authenticated tenant |
| `413` | Body over 64 KB |
| `422` | Invalid body, or an idempotency key reused with a different body |
| `429` | Per-tenant intake rate limit |

### Tests

| Suite | What it proves |
|---|---|
| `tests/unit` | State machine paths and step ceiling, guardrails, chunking and ingest, RRF and context packing, token bucket and pacing, provider adapters (`httpx.MockTransport`: retries, circuit breaker, key in header, tolerant parsing) |
| `tests/api` | Signature before parse, size cap, idempotent replay, tenant-scoped reads, the quick start, console auth, CSP, HTML escaping, payload budget |
| `tests/evals` | 25 synthetic cases through the production workflow. The golden scorecard covers state accuracy, injection block rate, schema validity, grounding rate and p95. |
| `tests/integration` | Real Postgres: RLS isolation and `WITH CHECK`, the append-only ledger, document replacement, `SKIP LOCKED`, backoff and dead-lettering, stale-lock recovery, HNSW starvation under RLS, KPI parity |
| `tests/architecture`, `tests/semantic`, `tests/security` | Layering, agent tool and topic caps, the YAML DAG and golden KPIs, HMAC and SSRF controls |

The integration suite needs a database:
`AEGIS_TEST_ADMIN_DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:54329/postgres uv run pytest tests/integration`.
[CONTRIBUTING.md](CONTRIBUTING.md) lists every check CI runs.

### Deploying on free tiers

The target is Render Free for the web service plus Supabase Free or Neon Free for Postgres
(ADR-006). Constraints that matter:

- Render spins down after 15 minutes idle, so the first request after idle is a cold start.
- Supabase's direct connection is IPv6-only, so use its **Session pooler** on port 5432.
  Pooled connections are safe because statements are not prepared server-side
  (`prepare_threshold=None`).
- Connect as a login role that is a member of `aegis_app`, never as `postgres`; the service
  enforces this at startup.
- Production (`AEGIS_ENV=production`) requires a webhook master key of at least 32 random
  characters and a real Ed25519 A2A signing key (`uv run python scripts/a2a_keygen.py`).

Quotas, measured headroom and the quantitative triggers for moving to paid tiers are in
[SYSTEM_DESIGN.md §2](docs/SYSTEM_DESIGN.md#2-0-economics).

### Project layout

```text
src/aegis/
├── domain/        models (state machine, documents, value objects), algorithms (RRF, knapsack, token bucket), errors
│   └── compliance/  sbom, cvss, advisories, profiles, clock, ledger, dossier, countdown, export, watchlist
├── ports/         typing.Protocol interfaces: LLMProvider, EmbeddingProvider, HybridRetriever, DocumentStore, TriageStore, TenantKeyRegistry, AdvisoryFeed, ComplianceRepository
├── adapters/      postgres_store, postgres_admin, memory_documents, document_sources, extractive_answerer, gemini_adapter, gemini_ollama, resilience, tenant_keys, jwks_client, fake_adapters, advisory_feeds, compliance_store
├── agents/        triage_workflow (grounded state machine), ingest, compliance_compiler, compliance_refresh, manifests (<10 tools/topics)
├── semantic/      YAML registry (Kahn DAG check) and RLS-safe SQL compiler
├── security/      webhook HMAC and per-tenant keys, untrusted-data sandbox, SSRF guard, JWS and dossier signing
├── protocols/     rest_api, tenant_auth, console, compliance_api, compliance_console (+ templates/static), mcp_server (read-only), a2a_card
├── evals/         scorecard formulas and harness
├── worker.py      outbox worker loop
└── bootstrap.py   explicit composition root (no DI framework)
examples/tenants/  quorwell-clinics, vantry-freight (synthetic documents)
migrations/        001 schema · 002 RLS hardening and app role · 003 tenant outbox index · 004 webhook key versions · 005 compliance SLA ledger · 006 watchlist re-checks · 007 document replacement
config/semantic/   metrics.yaml (governed KPIs)
scripts/           quickstart · ingest · send_triage · seed_demo · tenant_key · a2a_keygen · measure_footprint · bootstrap.sh · compliance: compile_dossier · demo_server · run_demo.sh · feed_canary
docs/              SYSTEM_DESIGN.md · CUSTOMISING.md · compliance.md · adr/ · benchmarks/ · images/
```

### Compliance module

Aegis also includes an optional, read-only compliance module. It cross-references an uploaded
SBOM with OSV.dev and the CISA KEV catalog, puts regulatory SLA clocks on each finding, and
produces a hashed, optionally signed evidence dossier. It shares the kit's tenancy, auth and
console, and the triage path doesn't depend on it. See [docs/compliance.md](docs/compliance.md).

### Known limitations

- A2A trust is bound to a partner's domain through TLS (keys come only from
  `https://{domain}/.well-known/jwks.json`); identity beyond the domain needs X.509 or mTLS.
- Webhook keys are per tenant, but all are derived from one master key, so that key must live
  only in the host's secret store; rotating it re-keys every tenant at once (ADR-011).
- Rate limits are per process, so a multi-replica deployment needs a shared store.

The injection scan's limit and the eval suite's scope are under [Evidence](#evidence). See
[SYSTEM_DESIGN.md §10.5](docs/SYSTEM_DESIGN.md#105-known-gaps-tracked-ordered-by-risk) for the
full list.

## Licence

MIT. See [LICENSE](LICENSE).
