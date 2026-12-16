# What you will need to change

The kit runs end to end on its own: ingest, retrieval, a grounded answer or an escalation,
tenant isolation in Postgres, and an audit trail. It is still a starting point. Each section
below covers one area: what the kit does today, where in the code you would change it, what
a production version usually needs, and roughly how big that job is.

The sizes assume an engineer who knows Python and Postgres. Your sources, your users and
your rules decide the real size.

- [Documents and chunking](#documents-and-chunking)
- [Embeddings and model choice](#embeddings-and-model-choice)
- [Authentication and tenant onboarding](#authentication-and-tenant-onboarding)
- [Deployment and secrets](#deployment-and-secrets)
- [Evaluation on real questions](#evaluation-on-real-questions)
- [Scaling past one process](#scaling-past-one-process)

## Documents and chunking

**What the kit does.** It reads Markdown, plain text and PDFs from a folder. PDFs need the
optional `pdf` extra (`uv sync --extra pdf`), and only PDFs with a text layer work. A
scanned PDF needs OCR, which the kit does not include.

Markdown is split by heading, and each chunk starts with its heading path, so a retrieved
passage still names its section. A chunk holds up to 220 tokens, and carries up to 40
tokens over from the chunk before it. Token counts are an estimate (words × 4/3), not the
embedding model's tokenizer. A chunk whose text repeats another's, ignoring case and
spacing, is dropped.

Each document gets a fingerprint: a hash of its content plus the embedding model's name.
Re-running ingest skips unchanged files and replaces changed ones; in Postgres the
replacement is one transaction. Chunks containing a known injection phrase are flagged on
ingest and quarantined on retrieval.

**Where to change it.**

- `src/aegis/adapters/document_sources.py`: `read_folder` and `read_file` turn files into
  `SourceDocument`s. Add a format or a source here.
- `src/aegis/domain/documents.py`: `chunk_document` holds the splitting strategy, and
  `estimate_tokens` the token count.
- `src/aegis/agents/ingest.py`: `DocumentIngestor.ingest` decides what is unchanged, then
  dedupes, embeds and flags.
- `src/aegis/adapters/postgres_store.py`: `PostgresDocumentStore.replace_document` writes
  one document and its chunks.

**What production usually needs.**

- Connectors for where your documents actually live (a drive, a wiki, a ticket system),
  each with its own auth and incremental sync.
- Deletes. A file removed from the folder stays in the index, because the kit only adds and
  replaces.
- Permissions inside a tenant. The kit keeps tenants apart, but every user in a tenant can
  retrieve every document in it.
- OCR, tables, HTML and slides, if your documents have them.
- A chunk size tuned on your own questions (see
  [evaluation](#evaluation-on-real-questions)), and the embedding model's real tokenizer if
  chunks must fit a hard limit.
- Ingest in a background queue for large batches, with retries and a report someone reads.

**Rough size.** A different chunking strategy, or one more file format: a day or two. Each
real connector with incremental sync and deletes: about a week. Per-document permissions
touch the schema, the RLS policies and retrieval, so allow a few weeks.

## Embeddings and model choice

**What the kit does.** Settings choose one embedder and one answerer.

- Embedders: `fake` hashes words and runs offline. It matches words, not meaning, and
  exists so the kit runs without a model. `ollama` runs `nomic-embed-text` locally, and
  `gemini` calls Google's API.
- Answerers: `extractive` is the offline default. No model writes the answer; it quotes the
  best-matching passage, and the run escalates unless that passage covers every term in the
  question. `ollama` runs `qwen2.5:7b` locally, and `gemini` calls Google's API. `fake`
  returns scripted outputs and is for tests.

A model's answer must parse into a strict schema, cite chunks that were actually retrieved,
and clear the confidence threshold in `config/semantic/metrics.yaml`. If it fails any of
these, the run escalates to a person. Vectors have 768 dimensions and are stored as
`halfvec(768)`.

**Where to change it.**

- `src/aegis/ports/interfaces.py`: the `LLMProvider` and `EmbeddingProvider` protocols a
  new model must implement.
- `src/aegis/bootstrap.py`: `build_llm` and `build_embedder` pick the adapter from
  settings, and `embedding_model_id` names the model in each document's fingerprint.
- `src/aegis/domain/models.py`: `EMBEDDING_DIM`. The column type is in
  `migrations/001_initial_schema.sql`.
- `src/aegis/agents/triage_workflow.py`: `build_grounded_prompt` and the grounding gate.

**What production usually needs.**

- A model chosen on its measured results against your own questions.
- A migration and a full re-embed if the new embedding model has a different dimension.
  With the same dimension, re-running ingest re-embeds every document, because the model's
  name is part of the fingerprint.
- For a hosted model, data-processing terms that fit your data. Never send real personal
  data to a free tier.
- Prompt changes handled like code: re-run the eval and compare before shipping.

**Rough size.** Another model behind the same protocols: a day or two, plus the eval run. A
dimension change with a re-embed of a real corpus: a few days, mostly migration and backfill.

## Authentication and tenant onboarding

**What the kit does.** Machines call the API with HMAC-signed requests. Each tenant's key is
derived from one master key and a version number, so the database stores versions and never
keys. `scripts/tenant_key.py rotate` moves a tenant to a new key, and the old key keeps
working for a grace period. The API compares signatures in constant time and rejects
timestamps outside its replay window. A request signed with one tenant's key cannot read
another tenant's runs.

The operator console uses HTTP Basic auth with one shared password, and stays off until that
password is set. Operators create tenants with `scripts/ingest.py --admin-url` or
`scripts/seed_demo.py`.

**Where to change it.**

- `src/aegis/protocols/tenant_auth.py`: `authenticate_tenant` is the request dependency that
  turns a signed request into a tenant id.
- `src/aegis/security/webhook_keys.py`: `derive_webhook_secret` and
  `verify_tenant_signature`.
- `src/aegis/protocols/console.py`: `require_console_auth`.
- `src/aegis/adapters/postgres_admin.py`: `ensure_tenant` registers a tenant.

**What production usually needs.**

- Real sign-in for people (SSO or OpenID Connect), kept separate from machine keys.
- Roles inside a tenant: who can ingest, who can read runs, who can see the audit trail.
- Console sign-in per user instead of one shared password.
- Onboarding that creates the tenant, its first key and its first admin, and records who
  did it.
- A way to hand keys over, and a rotation you have rehearsed.

**Rough size.** An identity provider for people plus per-tenant roles: one to two weeks.
Onboarding flows and an audit of admin actions on top: about another week.

## Deployment and secrets

**What the kit does.** `docker compose up -d` starts Postgres 17 with pgvector on localhost.
It keeps its data in memory, so the data is gone when the container stops. The service
parses its settings once at startup, from environment variables or `.env`, and refuses to
start if its database role is a superuser or can bypass row-level security. Migrations are
plain numbered SQL files. `api/index.py` is a stateless serverless demo: in memory, with no
model and no background worker.

**Where to change it.**

- `src/aegis/config.py`: `Settings`, with every option and its limits.
- `src/aegis/bootstrap.py`: `open_runtime` builds the service for memory or Postgres.
- `src/aegis/adapters/postgres_admin.py`: `apply_migrations` and `ensure_login`.
- `src/aegis/worker.py`: `run_worker_forever`, the background loop.
- `compose.yaml` and `api/index.py`.

**What production usually needs.**

- Managed Postgres with pgvector, backups, point-in-time recovery, and a restore you have
  tested.
- Secrets from a secrets manager at runtime, not from a `.env` file.
- Migrations run by your deploy pipeline, under an admin role the service never holds.
- TLS, a separate worker process, health checks, log shipping, and alerts on failed jobs and
  on the escalation rate.
- A decision on where the data is stored, if your customers ask.

**Rough size.** A first production deployment on a managed platform: about a week.
Hardening, monitoring and a restore drill: another week.

## Evaluation on real questions

**What the kit does.** `tests/evals/cases.yaml` holds 25 synthetic cases: answerable
questions, unanswerable ones and injection attempts. By default they run against scripted
model outputs, which tests the workflow's gates and not any model. The scores in
`tests/evals/golden_scorecard.json` come from that scripted run. With `AEGIS_EVAL_LIVE=1`,
the same cases run against local Ollama, gated on injection block rate, schema validity and
grounding. The live eval hands each case its own chunks, so it does not test retrieval.

**Where to change it.**

- `tests/evals/cases.yaml`: the cases.
- `src/aegis/evals/harness.py`: runs cases through the same `TriageWorkflow` the worker
  uses.
- `src/aegis/evals/scorecard.py`: the metrics and gates.
- `config/semantic/metrics.yaml`: `min_confidence`, the threshold a run's score must reach
  to complete (0.85).

**What production usually needs.**

- Questions from your real users, each with its answer and the document it should cite,
  written or checked by someone who knows the domain.
- A retrieval score (did the right chunk come back in the top results?), kept separate from
  answer quality.
- People grading a sample of answers, because a schema check cannot tell a good answer from
  a fluent wrong one.
- The eval in CI for prompt and model changes, and the escalation rate watched in
  production.
- A threshold set from evals on your own questions and model. Model-reported confidence is
  coarse: over 72 live calls on 16 December, `qwen2.5:7b` reported only 1.0, 0.95, 0.9 or
  0.8, so the kit's 0.85 falls between its two most common values below 1.0. Per-case
  outcomes also vary between runs, so compare rates over several runs, not one
  (`docs/benchmarks/eval_live_ollama_rates.json`).

**Rough size.** A first set of about 100 real questions with expected sources: a few days of
a domain expert's time, plus a day or two of engineering to add retrieval scoring.

## Scaling past one process

**What the kit does.** One process serves the API and, when enabled, runs the worker loop.
Jobs wait in a Postgres outbox, and workers claim them with `FOR UPDATE SKIP LOCKED`, so
several workers can share the queue without taking the same job. The rate limiter is a
token bucket in each process's memory. In memory mode everything lives in one process and
is lost on restart.

`scripts/measure_footprint.py` measured 5,000 synthetic chunks for
`docs/benchmarks/footprint.json` (16 December 2026): 6,559 bytes per stored chunk, about
51,000 chunks inside a 400 MB database budget after reserving 20% for runs, the outbox, the
ledger and bloat, and a hybrid query p95 of 6.75 to 8.66 ms over three runs. A run on
8 December on the same laptop measured 17.7 ms. The HNSW index was the largest single index.

**Where to change it.**

- `src/aegis/worker.py`: `run_worker_forever`.
- `src/aegis/adapters/postgres_store.py`: `PostgresTriageStore.claim_jobs`, and the pool in
  `create_pool`.
- `src/aegis/domain/algorithms.py`: `TenantTokenBucket`.
- `src/aegis/config.py`: `db_pool_min_size`, `db_pool_max_size` and `max_rpm`.

**What production usually needs.**

- Workers deployed separately from the API and scaled on queue depth.
- A rate limiter shared across processes, if your model provider's limit is per account.
- A connection pooler in front of Postgres once there are many processes. Check that it
  keeps the per-transaction tenant setting intact.
- Index and memory planning as the corpus grows.
- For very large tenants, partitioning or a dedicated database.

**Rough size.** Separate workers and a shared rate limiter: a few days. Partitioning, or
moving large tenants to their own databases: a few weeks, and worth doing only once your
measurements show the need.
