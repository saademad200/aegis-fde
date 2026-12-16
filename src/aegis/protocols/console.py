"""Thin operator console (ADR-005): server-rendered Jinja2, refreshed by vendored htmx.

Progressive enhancement: the first response already contains every panel, so the page works
without JavaScript; htmx only re-fetches partials. Total gzipped payload stays under 50 KB
(enforced by tests/api/test_console.py).
"""

from __future__ import annotations

import hmac
from collections.abc import Mapping
from datetime import UTC
from pathlib import Path
from typing import Annotated, Any, Final
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from aegis.bootstrap import Container
from aegis.domain.models import RunState, RunView, TenantId
from aegis.evals.scorecard import Scorecard
from aegis.semantic.compiler import compile_metric_sql
from aegis.semantic.registry import MetricRole

_HERE: Final = Path(__file__).parent
STATIC_DIR: Final = str(_HERE / "static")
TEMPLATES: Final = Jinja2Templates(directory=str(_HERE / "templates"))  # autoescape: .html on
HTMX_SRI: Final = "sha256-1v3HXyBOa976mbab8ebUrGm4o2T3eSn0XBNHa0AA9xc="
KPI_METRICS: Final = (
    ("total_runs", "Finished runs", "count"),
    ("grounded_completion_rate", "Answered with citations", "percent"),
    ("escalation_rate", "Escalated to a person", "percent"),
    ("avg_latency_ms", "Average latency", "ms"),
)
SCRIPTED_PROVIDER: Final = "scripted-fake"  # the eval harness's scripted outputs: no model runs
SUMMARY_CHARS: Final = 320
STATE_LABELS: Final[Mapping[RunState, str]] = {
    RunState.COMPLETED: "Completed",
    RunState.ESCALATED: "Escalated",
    RunState.FAILED: "Failed",
}

_basic = HTTPBasic(auto_error=False, realm="aegis-console")


def _container(request: Request) -> Container:
    container: Container = request.app.state.container
    return container


ConsoleContainer = Annotated[Container, Depends(_container)]


def require_console_auth(
    request: Request,
    credentials: Annotated[HTTPBasicCredentials | None, Depends(_basic)],
) -> None:
    token = _container(request).settings.console_token.get_secret_value()
    if not token:
        raise HTTPException(status_code=404)  # console disabled: do not advertise it
    supplied = credentials.password.encode() if credentials is not None else b""
    if not hmac.compare_digest(supplied, token.encode()):
        raise HTTPException(
            status_code=401,
            detail="Console credentials required",
            headers={"WWW-Authenticate": 'Basic realm="aegis-console"'},
        )


async def _kpis(ctr: Container, tenant: TenantId) -> list[dict[str, Any]]:
    values = {
        name: await ctr.store.run_metric(
            tenant, compile_metric_sql(ctr.catalog, name, MetricRole.ANALYST)
        )
        for name, _, _ in KPI_METRICS
    }
    no_runs = values["total_runs"] == 0
    tiles: list[dict[str, Any]] = []
    for name, label, unit in KPI_METRICS:
        value = values[name]
        if unit == "count":
            display = f"{value:,.0f}"
        elif no_runs:
            display = "None yet"
        elif unit == "percent":
            display = f"{value * 100:.1f}%"
        else:
            display = "under 1 ms" if value < 1 else f"{value:,.0f} ms"
        tiles.append({"name": name, "label": label, "display": display})
    return tiles


def score_column(ctr: Container) -> dict[str, str]:
    """Name the run score for what produced it: offline it is term coverage, not a probability."""
    threshold = f"{ctr.workflow.grounding_min_confidence:.2f}"
    if ctr.settings.llm_provider == "extractive":
        name = "Term coverage"
        meaning = (
            "Term coverage is the share of the question's content words found in the quoted "
            "passage. It is a heuristic, not a probability."
        )
    else:
        name = "Confidence"
        meaning = "Confidence is the score the model gives its own answer."
    return {
        "name": name,
        "threshold": threshold,
        "note": f"{meaning} A run that scores below {threshold} goes to a person. "
        f"The mark on each bar is that threshold.",
    }


def _reason(view: RunView, output: Mapping[str, Any], threshold: float, score_name: str) -> str:
    flags = [str(flag) for flag in output.get("injection_flags") or []]
    decision = output.get("decision")
    if view.state is RunState.FAILED:
        return "The run failed, so no answer was given."
    if any(flag.startswith("query:") for flag in flags):
        return (
            "Not answered: the question matched a prompt-injection marker, "
            "so it goes to a person without reaching the answerer."
        )
    if not decision:
        quarantined = sum(flag.startswith("chunk:") for flag in flags)
        extra = ""
        if quarantined:
            noun = "passage was" if quarantined == 1 else "passages were"
            extra = f" {quarantined} retrieved {noun} held back as a possible injection."
        return (
            f"Not answered: no usable passage was found, so the question goes to a person.{extra}"
        )
    score = view.confidence_score
    if score is not None and score < threshold:
        return (
            f"Not answered: {score_name.lower()} {score:.2f} is below the {threshold:.2f} "
            "threshold, so the question goes to a person."
        )
    cited = {str(c) for c in output.get("cited_chunk_ids") or []}
    given = {str(c.get("chunk_id")) for c in output.get("citations") or []}
    if not cited or not cited <= given:
        return (
            "Not answered: the answer cited a passage it was not given, "
            "so the question goes to a person."
        )
    return "Not answered: the answerer recommended escalation, so the question goes to a person."


def _run_row(view: RunView, threshold: float, score_name: str) -> dict[str, Any]:
    output = view.structured_output or {}
    decision = output.get("decision") or {}
    flags = len(output.get("injection_flags") or [])
    finished = view.state in STATE_LABELS
    summary = str(decision.get("summary", ""))
    if len(summary) > SUMMARY_CHARS:  # cut at a word boundary
        summary = summary[:SUMMARY_CHARS].rsplit(" ", 1)[0].rstrip(",;:") + "\u2026"
    score = view.confidence_score
    created = view.created_at.astimezone(UTC)
    completed = view.state is RunState.COMPLETED
    return {
        "run_id": str(view.run_id),
        "short_id": str(view.run_id)[:8],
        "state": view.state.value,
        "state_class": view.state.value.lower() if finished else "running",
        "state_label": STATE_LABELS.get(view.state, "In progress"),
        "question": view.question,
        "answer": summary if completed else "",
        "citations": [
            {
                "title": item.get("document_title") or "Untitled document",
                "chunk": item.get("chunk_index"),
                "page": item.get("page_number"),
            }
            for item in (output.get("citations") or [])
        ]
        if completed
        else [],
        "reason": _reason(view, output, threshold, score_name)
        if finished and not completed
        else "",
        "score": score,
        "score_text": f"{score:.2f}" if score is not None else "",
        "bar": round(max(0.0, min(score, 1.0)) * 100, 1) if score is not None else 0.0,
        "passes": score is not None and score >= threshold,
        "flags": flags,
        "flags_text": f"{flags} injection flag" + ("" if flags == 1 else "s"),
        "latency": "-"
        if view.latency_ms is None
        else ("under 1 ms" if view.latency_ms < 1 else f"{view.latency_ms:,} ms"),
        "created": created.strftime("%Y-%m-%d %H:%M"),
        "created_iso": created.isoformat(timespec="seconds"),
    }


async def _runs(ctr: Container, tenant: TenantId) -> list[dict[str, Any]]:
    threshold = ctr.workflow.grounding_min_confidence
    score_name = score_column(ctr)["name"]
    return [
        _run_row(view, threshold, score_name)
        for view in await ctr.store.list_recent_runs(tenant, limit=25)
    ]


def _scorecard(ctr: Container) -> Scorecard | None:
    path = ctr.settings.eval_scorecard_path
    if not path.is_file():
        return None
    try:
        return Scorecard.model_validate_json(path.read_bytes())
    except ValidationError:
        return None


def eval_view(card: Scorecard | None) -> dict[str, Any] | None:
    """Tiles for the last eval run, labelled by what produced the outputs.

    Scripted outputs include deliberately ungrounded and malformed answers, so their grounding and
    schema rates describe the scripts, not a model. A live run does not check end states (the
    harness passes check_states=False), so its state accuracy is 1.0 by construction and is not
    shown.
    """
    if card is None:
        return None

    def pct(value: float) -> str:
        return f"{value * 100:.1f}%"

    when = card.generated_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    if card.provider == SCRIPTED_PROVIDER:
        tiles = [
            ("Ended in the expected state", pct(card.state_accuracy)),
            ("Injections kept out of the prompt", pct(card.injection_block_rate)),
            ("Grounded scripted outputs", pct(card.grounding_rate)),
            ("Scripted outputs matching the schema", pct(card.schema_validity_rate)),
        ]
        note = (
            f"Last run {when}, on {card.total_cases} synthetic cases with scripted outputs "
            "instead of a model. Some scripted outputs are ungrounded or malformed on purpose, "
            "so the last two rates describe the scripts. The first two show how the pipeline "
            "handled them."
        )
    else:
        tiles = [
            ("Grounded answers", pct(card.grounding_rate)),
            ("Injections kept out of the prompt", pct(card.injection_block_rate)),
            ("Outputs matching the schema", pct(card.schema_validity_rate)),
            ("p95 latency", f"{card.p95_latency_ms:,.0f} ms"),
        ]
        note = f"Last run {when}, on {card.total_cases} synthetic cases against {card.provider}."
    return {"tiles": [{"label": label, "display": value} for label, value in tiles], "note": note}


def build_console_router() -> APIRouter:
    router = APIRouter(
        prefix="/console/{org_id}",
        dependencies=[Depends(require_console_auth)],
        include_in_schema=False,
    )

    @router.get("", response_class=HTMLResponse)
    async def console_page(org_id: UUID, request: Request, ctr: ConsoleContainer) -> HTMLResponse:
        tenant = TenantId(org_id)
        return TEMPLATES.TemplateResponse(
            request,
            "console/index.html",
            {
                "org_id": str(org_id),
                "htmx_sri": HTMX_SRI,
                "kpis": await _kpis(ctr, tenant),
                "runs": await _runs(ctr, tenant),
                "score": score_column(ctr),
                "evals": eval_view(_scorecard(ctr)),
            },
        )

    @router.get("/partials/kpis", response_class=HTMLResponse)
    async def kpis_partial(org_id: UUID, request: Request, ctr: ConsoleContainer) -> HTMLResponse:
        return TEMPLATES.TemplateResponse(
            request,
            "console/_kpis.html",
            {"org_id": str(org_id), "kpis": await _kpis(ctr, TenantId(org_id))},
        )

    @router.get("/partials/runs", response_class=HTMLResponse)
    async def runs_partial(org_id: UUID, request: Request, ctr: ConsoleContainer) -> HTMLResponse:
        return TEMPLATES.TemplateResponse(
            request,
            "console/_runs.html",
            {
                "org_id": str(org_id),
                "runs": await _runs(ctr, TenantId(org_id)),
                "score": score_column(ctr),
            },
        )

    @router.get("/partials/evals", response_class=HTMLResponse)
    async def evals_partial(org_id: UUID, request: Request, ctr: ConsoleContainer) -> HTMLResponse:
        return TEMPLATES.TemplateResponse(
            request,
            "console/_evals.html",
            {"org_id": str(org_id), "evals": eval_view(_scorecard(ctr))},
        )

    return router
