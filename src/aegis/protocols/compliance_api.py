"""Compliance evidence REST surface (ADR-013, ADR-014). Every route is tenant-signed.

POST .../watchlists/{id}/dossiers    compile: SBOM -> OSV + KEV -> ledger -> clocks -> dossier
GET  .../watchlists                  latest dossier per watchlist
GET  .../watchlists/{id}/dossier     exact stored bytes as json, md or a deterministic zip
GET  .../watchlists/{id}/countdowns  live clock states and deltas since a given instant

Compile order mirrors triage intake: size cap -> HMAC over the raw bytes -> parse -> tenant
match -> rate limit -> compile. A feed outage returns 503 and writes nothing.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Annotated, Any, Final, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Path, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError

from aegis.agents.compliance_compiler import DossierRequest, load_verified_dossier
from aegis.bootstrap import Container
from aegis.domain.compliance.clock import FindingEvaluation
from aegis.domain.compliance.countdown import countdown_report
from aegis.domain.compliance.dossier import (
    WATCHLIST_ID_PATTERN,
    ComplianceDossier,
    EvidenceAttestation,
)
from aegis.domain.compliance.export import build_evidence_zip, render_markdown
from aegis.domain.compliance.ledger import StoredDossier
from aegis.domain.compliance.profiles import FedrampClass, Framework
from aegis.domain.errors import (
    AdvisoryFeedUnavailableError,
    ComplianceInputError,
    SecurityViolationError,
)
from aegis.domain.models import TenantId
from aegis.protocols.tenant_auth import (
    ContainerDep,
    OrganizationHeader,
    SignatureHeader,
    TimestampHeader,
    authenticate_tenant,
    canonical_get_payload,
)
from aegis.security.dossier_signing import DossierSignature, sign_dossier
from aegis.security.jws import build_jwks

PREFIX: Final = "/api/v1/compliance"
MAX_EVALUATIONS: Final = 2_000
FEED_RETRY_AFTER_S: Final = "300"
WatchlistPath = Annotated[str, Path(pattern=WATCHLIST_ID_PATTERN)]


class DossierCompileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organization_id: UUID
    framework: Framework
    fedramp_class: FedrampClass | None = None
    # The SBOM travels as a string so its SHA-256 is taken over the exact submitted document.
    sbom_json: str = Field(min_length=2)
    evaluations: list[FindingEvaluation] = Field(default_factory=list, max_length=MAX_EVALUATIONS)
    evidence: dict[str, EvidenceAttestation] = Field(default_factory=dict, max_length=32)


class EvaluationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organization_id: UUID
    evaluation: FindingEvaluation


class WatchlistOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    watchlist_id: str
    framework: str
    dossier_sha256: str
    generated_at: datetime
    findings_total: int
    clocks_overdue: int


def dossier_file_name(stored: StoredDossier, extension: str) -> str:
    stamp = stored.generated_at.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"aegis-dossier-{stored.watchlist_id}-{stamp}.{extension}"


def dossier_signature(ctr: Container, stored: StoredDossier) -> DossierSignature | None:
    """Sign the stored dossier bytes, or None when no signing key is configured."""
    if ctr.dossier_signer is None:
        return None
    return sign_dossier(
        stored.dossier_json, ctr.dossier_signer, jwks_url=ctr.settings.compliance_jwks_url()
    )


def export_bytes(
    dossier: ComplianceDossier,
    stored: StoredDossier,
    fmt: Literal["json", "md", "zip"],
    signature: DossierSignature | None = None,
) -> tuple[bytes, str]:
    """The download body and media type. Pure in the stored bytes, so it is reproducible."""
    if fmt == "json":
        return stored.dossier_json, "application/json"
    markdown = render_markdown(dossier, stored.dossier_sha256).encode()
    if fmt == "md":
        return markdown, "text/markdown; charset=utf-8"
    sig_json = signature.model_dump_json(indent=2).encode() if signature is not None else None
    return build_evidence_zip(stored.dossier_json, markdown, sig_json), "application/zip"


async def verified_dossier_or_404(
    ctr: Container, tenant: TenantId, watchlist_id: str
) -> tuple[ComplianceDossier, StoredDossier]:
    try:
        found = await load_verified_dossier(ctr.compliance_repo, tenant, watchlist_id)
    except SecurityViolationError as exc:
        raise HTTPException(
            status_code=500, detail="Stored dossier failed its integrity check"
        ) from exc
    if found is None:
        raise HTTPException(status_code=404, detail="No dossier for this watchlist")
    return found


def build_compliance_router() -> APIRouter:
    router = APIRouter(prefix=PREFIX, tags=["compliance"])

    @router.post(
        "/watchlists/{watchlist_id}/dossiers",
        status_code=201,
        responses={401: {}, 403: {}, 413: {}, 422: {}, 429: {}, 503: {}},
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {"schema": DossierCompileRequest.model_json_schema()}
                },
            }
        },
    )
    async def compile_dossier(
        watchlist_id: WatchlistPath,
        request: Request,
        ctr: ContainerDep,
        x_aegis_organization: OrganizationHeader = None,
        x_aegis_timestamp: TimestampHeader = None,
        x_aegis_signature: SignatureHeader = None,
    ) -> JSONResponse:
        cap = ctr.settings.compliance_max_body_bytes
        declared = request.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > cap:
            raise HTTPException(status_code=413, detail="Request body too large")
        raw = await request.body()
        if len(raw) > cap:
            raise HTTPException(status_code=413, detail="Request body too large")
        tenant = await authenticate_tenant(
            ctr, x_aegis_organization, x_aegis_timestamp, x_aegis_signature, raw
        )
        try:
            payload = DossierCompileRequest.model_validate_json(raw)
        except ValidationError as exc:
            raise HTTPException(
                status_code=422, detail=exc.errors(include_url=False, include_input=False)
            ) from exc
        if payload.organization_id != tenant.value:
            raise HTTPException(
                status_code=403, detail="organization_id does not match X-Aegis-Organization"
            )
        if not ctr.compliance_rate_limiter.allow(tenant.value):
            raise HTTPException(status_code=429, detail="Tenant rate limit exceeded")
        try:
            compiled = await ctr.compliance.compile(
                tenant,
                DossierRequest(
                    watchlist_id=watchlist_id,
                    framework=payload.framework,
                    fedramp_class=payload.fedramp_class,
                    sbom_json=payload.sbom_json,
                    evaluations=tuple(payload.evaluations),
                    evidence=payload.evidence,
                ),
            )
        except ComplianceInputError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except AdvisoryFeedUnavailableError as exc:
            raise HTTPException(
                status_code=503, detail=str(exc), headers={"Retry-After": FEED_RETRY_AFTER_S}
            ) from exc
        body: dict[str, Any] = {
            "watchlist_id": watchlist_id,
            "dossier_sha256": compiled.dossier_sha256,
            "generated_at": compiled.dossier.generated_at.isoformat(),
            "summary": compiled.dossier.summary.model_dump(mode="json"),
            "unmatched_evaluations": list(compiled.unmatched_evaluations),
            "dossier": json.loads(compiled.dossier_json),
        }
        return JSONResponse(body, status_code=201)

    @router.post(
        "/watchlists/{watchlist_id}/evaluations",
        status_code=200,
        responses={401: {}, 403: {}, 404: {}, 413: {}, 422: {}, 429: {}, 503: {}},
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {"application/json": {"schema": EvaluationRequest.model_json_schema()}},
            }
        },
    )
    async def record_evaluation(
        watchlist_id: WatchlistPath,
        request: Request,
        ctr: ContainerDep,
        x_aegis_organization: OrganizationHeader = None,
        x_aegis_timestamp: TimestampHeader = None,
        x_aegis_signature: SignatureHeader = None,
    ) -> JSONResponse:
        cap = ctr.settings.compliance_max_body_bytes
        declared = request.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > cap:
            raise HTTPException(status_code=413, detail="Request body too large")
        raw = await request.body()
        if len(raw) > cap:
            raise HTTPException(status_code=413, detail="Request body too large")
        tenant = await authenticate_tenant(
            ctr, x_aegis_organization, x_aegis_timestamp, x_aegis_signature, raw
        )
        try:
            payload = EvaluationRequest.model_validate_json(raw)
        except ValidationError as exc:
            raise HTTPException(
                status_code=422, detail=exc.errors(include_url=False, include_input=False)
            ) from exc
        if payload.organization_id != tenant.value:
            raise HTTPException(
                status_code=403, detail="organization_id does not match X-Aegis-Organization"
            )
        if not ctr.compliance_rate_limiter.allow(tenant.value):
            raise HTTPException(status_code=429, detail="Tenant rate limit exceeded")
        try:
            compiled = await ctr.compliance.apply_evaluation(
                tenant, watchlist_id, payload.evaluation
            )
        except ComplianceInputError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except AdvisoryFeedUnavailableError as exc:
            raise HTTPException(
                status_code=503, detail=str(exc), headers={"Retry-After": FEED_RETRY_AFTER_S}
            ) from exc
        if compiled is None:
            raise HTTPException(status_code=404, detail="No dossier for this watchlist")
        body: dict[str, Any] = {
            "watchlist_id": watchlist_id,
            "dossier_sha256": compiled.dossier_sha256,
            "generated_at": compiled.dossier.generated_at.isoformat(),
            "summary": compiled.dossier.summary.model_dump(mode="json"),
            "unmatched_evaluations": list(compiled.unmatched_evaluations),
            "dossier": json.loads(compiled.dossier_json),
        }
        return JSONResponse(body)

    @router.get("/watchlists", response_model=list[WatchlistOut], responses={401: {}})
    async def list_watchlists(
        organization_id: UUID,
        request: Request,
        ctr: ContainerDep,
        x_aegis_timestamp: TimestampHeader = None,
        x_aegis_signature: SignatureHeader = None,
    ) -> list[WatchlistOut]:
        signed = canonical_get_payload("GET", request.url.path, request.url.query)
        tenant = await authenticate_tenant(
            ctr, organization_id, x_aegis_timestamp, x_aegis_signature, signed
        )
        rows = await ctr.compliance_repo.list_watchlists(tenant)
        return [
            WatchlistOut(
                watchlist_id=r.watchlist_id,
                framework=r.framework,
                dossier_sha256=r.dossier_sha256,
                generated_at=r.generated_at,
                findings_total=r.findings_total,
                clocks_overdue=r.clocks_overdue,
            )
            for r in rows
        ]

    @router.get("/watchlists/{watchlist_id}/dossier", responses={401: {}, 404: {}})
    async def download_dossier(
        watchlist_id: WatchlistPath,
        organization_id: UUID,
        request: Request,
        ctr: ContainerDep,
        format: Literal["json", "md", "zip"] = "json",
        x_aegis_timestamp: TimestampHeader = None,
        x_aegis_signature: SignatureHeader = None,
    ) -> Response:
        signed = canonical_get_payload("GET", request.url.path, request.url.query)
        tenant = await authenticate_tenant(
            ctr, organization_id, x_aegis_timestamp, x_aegis_signature, signed
        )
        dossier, stored = await verified_dossier_or_404(ctr, tenant, watchlist_id)
        signature = dossier_signature(ctr, stored)
        data, media_type = export_bytes(dossier, stored, format, signature)
        headers = {
            "Content-Disposition": f'attachment; filename="{dossier_file_name(stored, format)}"',
            "X-Aegis-Dossier-SHA256": stored.dossier_sha256,
            "Cache-Control": "no-store",
        }
        if signature is not None:
            headers["X-Aegis-Dossier-Signature"] = f"{signature.protected}..{signature.signature}"
            headers["X-Aegis-Signing-Kid"] = signature.key.kid
        return Response(data, media_type=media_type, headers=headers)

    @router.get("/signing-jwks.json")
    async def signing_jwks(ctr: ContainerDep) -> JSONResponse:
        """The public key that verifies dossier signatures (ADR-016). Public: no auth."""
        if ctr.dossier_signer is None:
            raise HTTPException(status_code=404, detail="Dossier signing is not configured")
        jwks = build_jwks(ctr.dossier_signer.jwk)
        return JSONResponse(jwks.model_dump(mode="json"), headers={"Cache-Control": "no-store"})

    @router.get("/watchlists/{watchlist_id}/dossier/verify", responses={401: {}, 404: {}})
    async def verify_dossier(
        watchlist_id: WatchlistPath,
        organization_id: UUID,
        request: Request,
        ctr: ContainerDep,
        x_aegis_timestamp: TimestampHeader = None,
        x_aegis_signature: SignatureHeader = None,
    ) -> JSONResponse:
        signed = canonical_get_payload("GET", request.url.path, request.url.query)
        tenant = await authenticate_tenant(
            ctr, organization_id, x_aegis_timestamp, x_aegis_signature, signed
        )
        _, stored = await verified_dossier_or_404(ctr, tenant, watchlist_id)
        signature = dossier_signature(ctr, stored)
        logged_at = await ctr.compliance_repo.logged_hash(
            tenant, watchlist_id, stored.dossier_sha256
        )
        body: dict[str, Any] = {
            "watchlist_id": watchlist_id,
            "dossier_sha256": stored.dossier_sha256,
            "generated_at": stored.generated_at.isoformat(),
            "integrity_ok": True,  # verified_dossier_or_404 re-hashed the stored bytes
            "logged": logged_at is not None,
            "logged_at": logged_at.isoformat() if logged_at is not None else None,
            "signed": signature is not None,
            "signature": signature.model_dump(mode="json") if signature is not None else None,
        }
        return JSONResponse(body)

    @router.get("/watchlists/{watchlist_id}/countdowns", responses={401: {}, 404: {}, 422: {}})
    async def countdowns(
        watchlist_id: WatchlistPath,
        organization_id: UUID,
        request: Request,
        ctr: ContainerDep,
        since: Annotated[AwareDatetime | None, Query()] = None,
        x_aegis_timestamp: TimestampHeader = None,
        x_aegis_signature: SignatureHeader = None,
    ) -> JSONResponse:
        signed = canonical_get_payload("GET", request.url.path, request.url.query)
        tenant = await authenticate_tenant(
            ctr, organization_id, x_aegis_timestamp, x_aegis_signature, signed
        )
        dossier, stored = await verified_dossier_or_404(ctr, tenant, watchlist_id)
        try:
            report = countdown_report(
                dossier,
                stored.dossier_sha256,
                since=since.astimezone(UTC) if since is not None else None,
                now=datetime.now(UTC),
            )
        except ComplianceInputError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return JSONResponse(report.model_dump(mode="json"))

    return router
