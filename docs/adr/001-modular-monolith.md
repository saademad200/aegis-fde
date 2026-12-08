# ADR-001: Modular Monolith FastAPI vs. Microservices

- **Status:** Accepted
- **Date:** 2026-12-07

## Context
The system must run inside a $0 free-tier compute envelope (512 MB RAM on Render Free or 2 GB ephemeral serverless on Vercel Hobby) while preserving strict package boundaries and zero-effort local testing.

## Decision
Build a single Python 3.11+ FastAPI Modular Monolith with strict internal package boundaries (`domain/`, `semantic/`, `agents/`, `protocols/`, `ports/`, `adapters/`, `security/`). Enforce boundaries with automated architecture tests.

## Alternatives Considered
- **Microservices (separate ingest, retrieval, agent, and eval services):** Rejected due to multi-container RAM overhead, network serialization latency, distributed tracing complexity, and paid hosting requirements at Day 0.

## Tradeoffs
- **Pros:** Zero inter-service HTTP hop, atomic Postgres transactions across ingestion/outbox/audit ledger, single CI pipeline, fits under 150 MB RAM.
- **Cons:** Shared process failure domain. Mitigated via strict async timeouts, bounded queues, circuit breakers, and pure non-blocking I/O.

## Exit Strategy
Extract `worker` and `ingest` into standalone containers when sustained p95 API latency exceeds 400ms from CPU contention or resident RAM exceeds 400 MB.
