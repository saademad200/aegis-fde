# Aegis-FDE

Multi-tenant, grounded incident triage: a FastAPI modular monolith on PostgreSQL + pgvector
(hybrid RAG under row-level security), deterministic FSM orchestration, and a governed YAML
semantic layer.

Status: under active development. Architecture decisions live in [`docs/adr/`](docs/adr/).

## Quick start

```bash
./scripts/bootstrap.sh   # uv sync, ruff, mypy --strict, pytest
```
