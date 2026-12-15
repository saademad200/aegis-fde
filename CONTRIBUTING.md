# Contributing

Thanks for looking. If a rule below blocks something you need, open an issue and explain
the case before you write the code.

## Set up

You need [uv](https://docs.astral.sh/uv/) and, for the Postgres tests, Docker.

```bash
uv sync --all-groups              # Python 3.11+, dev tools, and pypdf for the PDF tests
uv run scripts/quickstart.py      # the in-memory demo; it should end "All 8 checks passed"
docker compose up -d              # Postgres 17 + pgvector on 127.0.0.1:54329, data in tmpfs
```

`scripts/bootstrap.sh` runs the install and every check below except the integration tests.

## Checks

CI runs these on every pull request and on every push to `main`. Run them before you open
a pull request:

```bash
uv run ruff check src tests scripts
uv run ruff format --check src tests scripts
uv run mypy src scripts                 # strict mode, configured in pyproject.toml
uv run pytest                           # integration tests skip without a database
AEGIS_TEST_ADMIN_DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:54329/postgres \
  uv run pytest tests/integration       # creates and drops its own database
```

Ruff and mypy must report zero warnings. A test that needs Postgres goes in
`tests/integration/`, where it runs against a real database as the same NOBYPASSRLS role
the service uses.

The live model eval is opt-in and needs local Ollama with `qwen2.5:7b` and `nomic-embed-text`:

```bash
AEGIS_EVAL_LIVE=1 uv run pytest tests/evals -m live_llm
```

## Layout

`src/aegis/` is one deployable service split into layers. `tests/architecture/` enforces
which layer may import which:

| Layer | Holds | May import |
|---|---|---|
| `domain/` | Pure types and algorithms, no I/O | `domain` |
| `semantic/` | The metric catalog and its SQL | `domain` |
| `security/` | Guardrails, signatures, key derivation | `domain` |
| `ports/` | `typing.Protocol` interfaces | `domain`, `semantic` |
| `agents/` | Workflows and services (triage, ingest) | `domain`, `ports`, `security`, `semantic` |
| `adapters/` | Postgres, Ollama, Gemini, files, in-memory stand-ins | `domain`, `ports`, `security`, `semantic`, `config` |
| `evals/` | The eval harness and scorecard | `domain`, `ports`, `agents`, `adapters`, `security` |
| `protocols/` | HTTP, MCP and A2A surfaces | not restricted |

Only `bootstrap.py`, `worker.py` and `protocols/` may import `bootstrap`, the one place
objects are built and wired. There is no dependency-injection framework. A new adapter implements a port, and
`bootstrap.py` chooses it from settings.

## Rules the code relies on

A test, a migration or a reviewer depends on each of these.

- **The database enforces tenant isolation.** Every tenant table has `FORCE ROW LEVEL
  SECURITY`. Tenant queries run inside `tenant_transaction`, which sets
  `app.current_org_id` for that transaction only. Never disable RLS. Never connect the
  service as a superuser or a `BYPASSRLS` role; `verify_database` refuses to start if you do.
- **Parameterised SQL only.** Values go in as parameters. Identifiers go through
  `psycopg.sql.Identifier`. No string formatting of SQL.
- **Migrations are append-only.** Add a new numbered file to `migrations/`; never edit one
  that has shipped. Grant the app role only what the change needs.
- **Parse at the edge.** Raw YAML, JSON, environment variables and model output are parsed
  once, into Pydantic models with `extra="forbid"`, where they enter the system.
- **Retrieved text is data.** Document chunks and webhook payloads reach a model only inside
  `<untrusted_data nonce="...">` tags with a fresh random nonce, through
  `security/guardrails.py`.
- **Constant-time signature checks.** Compare MACs and signatures with
  `hmac.compare_digest`, never `==`.
- **Small agents.** Every agent manifest stays under 10 tools and 10 topics.
- **Memory budget.** The API process stays under 250 MB resident. No `torch` or other
  in-process models; models run in Ollama or behind an API.
  `scripts/measure_footprint.py` measures the process.
- **No real personal data in tests or examples.** Fixtures are synthetic, and nothing
  real goes to a free-tier model API.
- **No secrets in git.** Never commit `.env`, `.mcp.json` or tokens. Gitleaks runs in CI.

## Pull requests

Keep each pull request to one change, with tests that fail without it. In the description,
say what you measured and how; a reviewer will ask where any unsourced number came from.
