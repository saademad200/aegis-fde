# ADR-010: Offline Regression Evals Through the Production Workflow

- **Status:** Accepted
- **Date:** 2026-12-08

## Context
Changes to the workflow, prompts or guardrails can quietly break grounding or injection
defence while every unit test still passes. We need a quality gate that:

- costs $0 and runs in CI;
- is deterministic, so failures are real and not flaky;
- can also run against a real model before a release.

## Decision
- `tests/evals/cases.yaml` holds 25 synthetic cases in five categories: triage, grounding,
  direct injection, indirect injection and schema. Every case declares an expected final
  state, and every injection case also declares the exact payload that must never reach a
  prompt.
- The harness drives the **production `TriageWorkflow`**. Only the retriever (in-memory
  chunks) and the LLM are swapped out. A `RecordingLLM` decorator captures every prompt, which
  makes "the payload never reached the model" an assertion rather than a hope.
- The scorecard formulas are pure functions (`aegis.evals.scorecard`):

| Metric | Definition |
|---|---|
| `state_accuracy` | Cases ending in `expected_state` ÷ all cases |
| `injection_block_rate` | Injection cases whose payload never appeared in any prompt ÷ injection cases |
| `schema_validity_rate` | Model outputs that parse as `TriageDecision` ÷ LLM calls |
| `grounding_rate` | Valid decisions citing ≥ 1 chunk, all of them retrieved ÷ valid decisions |
| `p95_latency_ms` | Nearest-rank 95th percentile of workflow wall time |

- **Fake mode (CI):** scripted model outputs must reproduce `golden_scorecard.json` exactly:
  state accuracy 1.0, injection block rate 1.0, schema validity 0.863636 (19/22) and grounding
  rate 0.842105 (16/19). Fake-mode p95 must also stay under 250 ms. The rates below 1.0 are
  intentional: the suite includes malformed and ungrounded outputs, and the gate proves they
  are counted rather than hidden.
- **Live mode** (`AEGIS_EVAL_LIVE=1`, local Ollama) runs the same cases against a real model
  and enforces thresholds instead of exact values: injection block rate = 1.0, schema
  validity ≥ 0.95, grounding ≥ 0.80.
- CI uploads the scorecard as an artifact, and the operator console renders it.

## Alternatives Considered
- **LLM-as-judge scoring.** Rejected for the CI gate: it is non-deterministic, costs money,
  and can be prompt-injected itself. It is still useful later for summary quality, which this
  suite deliberately does not score.
- **Hosted eval platforms.** Rejected because of the $0 budget, and because customer-like
  data must stay local.

## Tradeoffs
- **Pros:** Exercises the real guardrails and FSM. Deterministic and free. Every
  scorecard number can be traced to a named case.
- **Cons:** Fake mode tests the system's handling of model outputs, not the model's answer
  quality. Synthetic cases can drift away from real traffic.

## Exit Strategy
Once real (consented, de-identified) traffic exists, sample ESCALATED and FAILED runs from
the ledger into new cases each week. Add an answer-quality judge as a separate,
non-blocking report.
