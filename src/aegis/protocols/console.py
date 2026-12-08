"""Thin operator console (ADR-005): server-rendered Jinja2, refreshed by vendored htmx.

Progressive enhancement: the first response already contains every panel, so the page works
without JavaScript; htmx only re-fetches partials. Total gzipped payload stays under 50 KB
(enforced by tests/api/test_console.py).
"""

from __future__ import annotations

import hmac
from pathlib import Path
from typing import Annotated, Any, Final
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from aegis.bootstrap import Container
from aegis.domain.models import TenantId
from aegis.evals.scorecard import Scorecard
from aegis.semantic.compiler import compile_metric_sql
from aegis.semantic.registry import MetricRole

_HERE: Final = Path(__file__).parent
STATIC_DIR: Final = str(_HERE / "static")
TEMPLATES: Final = Jinja2Templates(directory=str(_HERE / "templates"))  # autoescape: .html on
HTMX_SRI: Final = "sha256-1v3HXyBOa976mbab8ebUrGm4o2T3eSn0XBNHa0AA9xc="
KPI_METRICS: Final = (
    ("grounded_completion_rate", "Grounded completion", "percent"),
    ("escalation_rate", "Escalation rate", "percent"),
    ("avg_latency_ms", "Avg latency", "ms"),
    ("total_runs", "Finished runs", "count"),
)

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
    tiles: list[dict[str, Any]] = []
    for metric_name, label, unit in KPI_METRICS:
        compiled = compile_metric_sql(ctr.catalog, metric_name, MetricRole.ANALYST)
        value = await ctr.store.run_metric(tenant, compiled)
        if unit == "percent":
            display = f"{value * 100:.1f}%"
        elif unit == "ms":
            display = f"{value:.0f} ms"
        else:
            display = f"{value:.0f}"
        tiles.append({"name": metric_name, "label": label, "display": display})
    return tiles


async def _runs(ctr: Container, tenant: TenantId) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for view in await ctr.store.list_recent_runs(tenant, limit=25):
        output = view.structured_output or {}
        decision = output.get("decision") or {}
        rows.append(
            {
                "run_id": str(view.run_id),
                "short_id": str(view.run_id)[:8],
                "state": view.state.value,
                "confidence": f"{view.confidence_score:.2f}"
                if view.confidence_score is not None
                else "-",
                "latency": f"{view.latency_ms} ms" if view.latency_ms is not None else "-",
                "summary": str(decision.get("summary", ""))[:160],
                "flags": len(output.get("injection_flags") or []),
                "created_at": view.created_at.strftime("%Y-%m-%d %H:%M"),
            }
        )
    return rows


def _scorecard(ctr: Container) -> Scorecard | None:
    path = ctr.settings.eval_scorecard_path
    if not path.is_file():
        return None
    try:
        return Scorecard.model_validate_json(path.read_bytes())
    except ValidationError:
        return None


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
                "scorecard": _scorecard(ctr),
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
            {"org_id": str(org_id), "runs": await _runs(ctr, TenantId(org_id))},
        )

    @router.get("/partials/evals", response_class=HTMLResponse)
    async def evals_partial(org_id: UUID, request: Request, ctr: ConsoleContainer) -> HTMLResponse:
        return TEMPLATES.TemplateResponse(
            request, "console/_evals.html", {"org_id": str(org_id), "scorecard": _scorecard(ctr)}
        )

    return router
