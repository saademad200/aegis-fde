"""REST surface (ADR-007): durable webhook intake, run queries, governed metric SQL, agent card.

Intake order is deliberate: size cap -> tenant HMAC over the raw bytes -> parse -> tenant
match -> rate limit -> transactional enqueue. Unauthenticated input is never parsed.
Authentication lives in `tenant_auth` (ADR-011); compliance routes in `compliance_api`.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Final
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from aegis import __version__
from aegis.bootstrap import Container, open_runtime
from aegis.config import Settings
from aegis.domain.errors import IdempotencyConflictError
from aegis.domain.models import RunState
from aegis.protocols.a2a_card import CARD_PATH
from aegis.protocols.compliance_api import build_compliance_router
from aegis.protocols.compliance_console import build_compliance_console_router
from aegis.protocols.console import STATIC_DIR, build_console_router
from aegis.protocols.tenant_auth import (
    AUTH_FAILED,
    ContainerDep,
    OrganizationHeader,
    SignatureHeader,
    TimestampHeader,
    authenticate_tenant,
    canonical_get_payload,
)
from aegis.security.jws import JWKS_PATH
from aegis.semantic.compiler import compile_metric_sql
from aegis.semantic.registry import MetricRole
from aegis.worker import run_compliance_refresh_forever, run_worker_forever

__all__ = ["AUTH_FAILED", "canonical_get_payload", "create_app"]

MAX_BODY_BYTES: Final = 64 * 1024
WORKER_SHUTDOWN_TIMEOUT_S: Final = 10.0
CONSOLE_CSP: Final = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


class TriageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organization_id: UUID
    idempotency_key: str = Field(min_length=8, max_length=128, pattern=r"^[A-Za-z0-9_\-:.]+$")
    query: str = Field(min_length=3, max_length=4000)


class TriageAccepted(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: UUID
    state: RunState


class RunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: UUID
    state: RunState
    confidence_score: float | None
    latency_ms: int | None
    total_tokens: int
    structured_output: dict[str, Any] | None
    created_at: datetime


class McpToolInvocation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    arguments: dict[str, Any] = Field(default_factory=dict)


def create_app(container: Container | None = None, settings: Settings | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with AsyncExitStack() as stack:
            ctr: Container = (
                container
                if container is not None
                else await stack.enter_async_context(open_runtime(settings))
            )
            app.state.container = ctr
            stop = asyncio.Event()
            tasks: list[asyncio.Task[None]] = []
            if ctr.settings.worker_enabled:
                tasks.append(
                    asyncio.create_task(
                        run_worker_forever(
                            ctr.store,
                            ctr.workflow,
                            stop=stop,
                            poll_interval_s=ctr.settings.worker_poll_interval_s,
                        ),
                        name="aegis-outbox-worker",
                    )
                )
                if ctr.compliance_refresher is not None:
                    tasks.append(
                        asyncio.create_task(
                            run_compliance_refresh_forever(ctr.compliance_refresher, stop=stop),
                            name="aegis-compliance-refresh",
                        )
                    )
            try:
                yield
            finally:
                stop.set()
                for task in tasks:
                    try:
                        await asyncio.wait_for(task, timeout=WORKER_SHUTDOWN_TIMEOUT_S)
                    except TimeoutError:
                        task.cancel()

    app = FastAPI(title="Aegis-FDE Platform API", version=__version__, lifespan=lifespan)
    app.add_middleware(GZipMiddleware, minimum_size=500)

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/console"):
            response.headers["Content-Security-Policy"] = CONSOLE_CSP
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Cache-Control"] = "no-store"
        return response

    app.mount("/static", StaticFiles(directory=Path(STATIC_DIR)), name="static")
    app.include_router(build_console_router())
    app.include_router(build_compliance_router())
    app.include_router(build_compliance_console_router())

    @app.get("/health")
    async def health(ctr: ContainerDep) -> dict[str, str]:
        return {
            "status": "ok",
            "domain": ctr.catalog.domain,
            "storage": ctr.settings.storage_backend,
        }

    @app.get(CARD_PATH)
    async def agent_card(ctr: ContainerDep, response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = "public, max-age=300"
        card: dict[str, Any] = ctr.agent_card.model_dump(mode="json")
        return card

    @app.get(JWKS_PATH)
    async def jwks(ctr: ContainerDep) -> JSONResponse:
        """Public signing keys (current + retired). Partners verify agent cards against these."""
        return JSONResponse(
            ctr.a2a_jwks.model_dump(mode="json"),
            media_type="application/jwk-set+json",
            headers={"Cache-Control": "public, max-age=300"},
        )

    @app.get("/api/v1/semantic/metrics/{metric_name}/sql")
    async def compile_metric(metric_name: str, ctr: ContainerDep) -> dict[str, Any]:
        try:
            compiled = compile_metric_sql(ctr.catalog, metric_name, MetricRole.AGENT_READONLY)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return {"metric_name": compiled.metric_name, "sql": compiled.sql, "params": compiled.params}

    @app.get("/api/v1/mcp/tools")
    async def mcp_tools(ctr: ContainerDep) -> dict[str, list[str]]:
        """Read-only MCP surface: the governed-metric tools the gateway can run (ADR-007)."""
        return {"tools": ctr.mcp_gateway.list_tools()}

    @app.post("/api/v1/mcp/tools/{tool_name}", responses={403: {}, 404: {}, 422: {}})
    async def mcp_invoke(
        tool_name: str, ctr: ContainerDep, invocation: McpToolInvocation | None = None
    ) -> dict[str, Any]:
        """Invoke one read-only tool. No mutation, no tenant data — governed metadata only."""
        arguments = invocation.arguments if invocation is not None else {}
        try:
            return ctr.mcp_gateway.invoke_readonly_tool(tool_name, arguments)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post(
        "/api/v1/triage",
        status_code=202,
        response_model=TriageAccepted,
        responses={401: {}, 403: {}, 413: {}, 422: {}, 429: {}},
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {"application/json": {"schema": TriageRequest.model_json_schema()}},
            }
        },
    )
    async def triage_intake(
        request: Request,
        ctr: ContainerDep,
        x_aegis_organization: OrganizationHeader = None,
        x_aegis_timestamp: TimestampHeader = None,
        x_aegis_signature: SignatureHeader = None,
    ) -> JSONResponse:
        declared = request.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Request body too large")
        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Request body too large")
        tenant = await authenticate_tenant(  # before any parsing
            ctr, x_aegis_organization, x_aegis_timestamp, x_aegis_signature, raw
        )
        try:
            payload = TriageRequest.model_validate_json(raw)
        except ValidationError as exc:
            raise HTTPException(
                status_code=422, detail=exc.errors(include_url=False, include_input=False)
            ) from exc
        if payload.organization_id != tenant.value:
            raise HTTPException(
                status_code=403, detail="organization_id does not match X-Aegis-Organization"
            )
        if not ctr.rate_limiter.allow(tenant.value):
            raise HTTPException(status_code=429, detail="Tenant rate limit exceeded")
        try:
            result = await ctr.store.enqueue_triage(
                tenant,
                idempotency_key=payload.idempotency_key,
                request_hash=hashlib.sha256(raw).hexdigest(),
                input_payload={"query": payload.query},
            )
        except IdempotencyConflictError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        headers = {"Idempotent-Replayed": "true"} if result.replayed else None
        return JSONResponse(dict(result.body), status_code=result.status_code, headers=headers)

    @app.get("/api/v1/runs/{run_id}", response_model=RunResponse, responses={401: {}, 404: {}})
    async def get_run(
        run_id: UUID,
        organization_id: UUID,
        request: Request,
        ctr: ContainerDep,
        x_aegis_timestamp: TimestampHeader = None,
        x_aegis_signature: SignatureHeader = None,
    ) -> RunResponse:
        signed = canonical_get_payload("GET", request.url.path, request.url.query)
        tenant = await authenticate_tenant(
            ctr, organization_id, x_aegis_timestamp, x_aegis_signature, signed
        )
        view = await ctr.store.get_run(tenant, run_id)
        if view is None:
            raise HTTPException(status_code=404, detail="Run not found")
        return RunResponse(
            run_id=view.run_id,
            state=view.state,
            confidence_score=view.confidence_score,
            latency_ms=view.latency_ms,
            total_tokens=view.total_tokens,
            structured_output=dict(view.structured_output) if view.structured_output else None,
            created_at=view.created_at,
        )

    return app
