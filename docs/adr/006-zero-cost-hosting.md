# ADR-006: $0 Free Hosting Strategy (Vercel Hobby Python / Render Free + Supabase/Neon Free)

- **Status:** Accepted
- **Date:** 2026-12-07

## Context
Strict $0 upfront operating budget until external SLA traffic justifies paid infrastructure, with zero risk of surprise cloud bills (no credit card on file).

## Decision
Deploy API on Render Free (or Vercel Hobby Python Fluid Compute) with PostgreSQL on Supabase Free (paired with `?read_only=true` MCP) or Neon Free, plus Gemini Developer API Free Tier for synthetic demos and local Ollama for development.

## Alternatives Considered
- **AWS ECS Fargate + RDS / GCP Cloud Run + Cloud SQL:** Rejected for Day 0 due to baseline NAT/RDS monthly spend ($30 to $80+/month).

## Tradeoffs
- **Pros:** Guaranteed $0/month burn, full Docker/ASGI portability to AWS ECS/Terraform later.
- **Cons:** Render Free sleeps after 15m idle; Supabase pauses after 7d idle (mitigated via a 3-day GitHub Actions health ping).

## Exit Strategy
Upgrade to Render Starter ($7/mo) + Supabase Pro ($25/mo) or AWS ECS Fargate + Terraform once external SLA traffic begins.
