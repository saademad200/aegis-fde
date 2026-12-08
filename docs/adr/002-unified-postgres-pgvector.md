# ADR-002: Unified PostgreSQL + pgvector + tsvector vs. Dedicated Vector DB

- **Status:** Accepted
- **Date:** 2026-12-07

## Context
Enterprise RAG requires tenant isolation, exact lexical matching for identifiers/error codes, dense semantic recall, and atomic consistency between documents, chunks, and audit records.

## Decision
Use a single PostgreSQL database with `pgvector` (`halfvec(768)` + HNSW) and native `tsvector` (GIN) plus Row Level Security (`FORCE ROW LEVEL SECURITY`).

## Alternatives Considered
- **Pinecone / Qdrant / Weaviate + separate Postgres:** Rejected due to dual-write synchronization drift, separate RBAC/tenant isolation layers, and extra free-tier expiration/cost surface.

## Tradeoffs
- **Pros:** Single ACID transaction, native RLS tenant isolation, zero sync bugs, `halfvec(768)` halves storage/RAM (~111 MB for 50k chunks including HNSW graph).
- **Cons:** Vector index competes for shared DB RAM. Mitigated via `halfvec` quantization and conservative `m=16, ef_construction=64`.

## Exit Strategy
Migrate dense ANN search to a dedicated Qdrant or `pgvectorscale` node once corpus size exceeds 500k chunks or DB storage crosses 400 MB (80% of 500 MB free tier).
