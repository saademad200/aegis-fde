"""REST surface (ADR-007): durable webhook intake, run queries, governed metric SQL, agent card.

Intake order is deliberate: size cap -> HMAC over the raw bytes -> parse -> rate limit ->
transactional enqueue. Unauthenticated input is never parsed.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Final
from uuid import UUID

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from aegis import __version__
from aegis.bootstrap import Container, open_runtime
from aegis.config import Settings
from aegis.domain.errors import IdempotencyConflictError, SecurityViolationError
from aegis.domain.models import RunState, TenantId
from aegis.protocols.a2a_card import SignedAgentCard
from aegis.protocols.console import STATIC_DIR, build_console_router
from aegis.security.webhook import verify_webhook_signature
from aegis.semantic.compiler import compile_metric_sql
from aegis.semantic.registry import MetricRole
from aegis.worker import run_worker_forever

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


def get_container(request: Request) -> Container:
    container: Container = request.app.state.container
    return container


ContainerDep = Annotated[Container, Depends(get_container)]
TimestampHeader = Annotated[int | None, Header(alias="X-Aegis-Timestamp")]
SignatureHeader = Annotated[str | None, Header(alias="X-Aegis-Signature")]


def _authenticate(
    ctr: Container, timestamp: int | None, signature: str | None, signed: bytes
) -> None:
    if timestamp is None or signature is None:
        raise HTTPException(status_code=401, detail="Missing signature headers")
    try:
        verify_webhook_signature(
            secret=ctr.settings.webhook_secret.get_secret_value(),
            timestamp=timestamp,
            raw_body=signed,
            provided_signature=signature,
        )
    except SecurityViolationError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


def canonical_get_payload(method: str, path: str, query: str) -> bytes:
    """Bytes signed for body-less requests: binds the signature to the exact resource."""
    return f"{method.upper()} {path}?{query}".encode()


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
            worker: asyncio.Task[None] | None = None
            if ctr.settings.worker_enabled:
                worker = asyncio.create_task(
                    run_worker_forever(
                        ctr.store,
                        ctr.workflow,
                        stop=stop,
                        poll_interval_s=ctr.settings.worker_poll_interval_s,
                    ),
                    name="aegis-outbox-worker",
                )
            try:
                yield
            finally:
                stop.set()
                if worker is not None:
                    try:
                        await asyncio.wait_for(worker, timeout=WORKER_SHUTDOWN_TIMEOUT_S)
                    except TimeoutError:
                        worker.cancel()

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

    @app.get("/health")
    async def health(ctr: ContainerDep) -> dict[str, str]:
        return {
            "status": "ok",
            "domain": ctr.catalog.domain,
            "storage": ctr.settings.storage_backend,
        }

    @app.get("/.well-known/agent-card.json")
    async def agent_card(ctr: ContainerDep) -> dict[str, Any]:
        card = SignedAgentCard(
            agent_id="aegis-fde-core",
            organization_domain="aegis.local",
            capabilities=("hybrid_rag_triage", "semantic_kpi_query", "approval_gated_escalation"),
        ).sign(ctr.settings.a2a_signing_secret.get_secret_value())
        return card.model_dump(mode="json")

    @app.get("/api/v1/semantic/metrics/{metric_name}/sql")
    async def compile_metric(metric_name: str, ctr: ContainerDep) -> dict[str, Any]:
        try:
            compiled = compile_metric_sql(ctr.catalog, metric_name, MetricRole.AGENT_READONLY)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return {"metric_name": compiled.metric_name, "sql": compiled.sql, "params": compiled.params}

    @app.post(
        "/api/v1/triage",
        status_code=202,
        response_model=TriageAccepted,
        responses={401: {}, 413: {}, 422: {}, 429: {}},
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
        x_aegis_timestamp: TimestampHeader = None,
        x_aegis_signature: SignatureHeader = None,
    ) -> JSONResponse:
        declared = request.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Request body too large")
        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Request body too large")
        _authenticate(ctr, x_aegis_timestamp, x_aegis_signature, raw)  # before any parsing
        try:
            payload = TriageRequest.model_validate_json(raw)
        except ValidationError as exc:
            raise HTTPException(
                status_code=422, detail=exc.errors(include_url=False, include_input=False)
            ) from exc
        if not ctr.rate_limiter.allow(payload.organization_id):
            raise HTTPException(status_code=429, detail="Tenant rate limit exceeded")
        try:
            result = await ctr.store.enqueue_triage(
                TenantId(payload.organization_id),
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
        _authenticate(ctr, x_aegis_timestamp, x_aegis_signature, signed)
        view = await ctr.store.get_run(TenantId(organization_id), run_id)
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
