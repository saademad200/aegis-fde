# ADR-005: Python FastAPI + Minimal Thin UI vs. Pure Next.js

- **Status:** Accepted
- **Date:** 2026-12-07

## Context
Operators need inspection views (recent runs, governed KPIs, eval scorecards), not rich client-side state. The product's complexity lives in the Python backend: AI governance, retrieval, and reliability.

## Decision
Serve a lightweight Jinja2/HTMX ops and eval inspection console directly from FastAPI alongside a clean OpenAPI 3.1 contract.

## Alternatives Considered
- **Full Next.js / TypeScript frontend:** Rejected to eliminate dual-runtime build bloat and keep review focus on Python AI systems depth.

## Tradeoffs
- **Pros:** Single language repo, sub-50 KB HTML payload, native SSE streaming, zero Node build overhead in production.
- **Cons:** Not intended for rich collaborative canvas UIs.

## Exit Strategy
Mount a decoupled Next.js SPA against `/api/v1/*` only if interactive collaborative workspace features become a commercial requirement.
