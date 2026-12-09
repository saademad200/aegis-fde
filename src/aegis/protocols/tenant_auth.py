"""Tenant authentication shared by every signed REST route (ADR-011).

The tenant is named in `X-Aegis-Organization` (or the `organization_id` query parameter on
body-less GETs) and its signature is checked with that tenant's derived key, so one tenant's
key can never act for another. The check order (headers -> timestamp window -> key lookup ->
HMAC) and a dummy verification for unknown tenants keep responses identical whether or not an
organization exists.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Final
from uuid import UUID

from fastapi import Depends, Header, HTTPException, Request

from aegis.bootstrap import Container
from aegis.domain.errors import SecurityViolationError
from aegis.domain.models import TenantId, WebhookKeyState
from aegis.security.webhook import check_timestamp_window
from aegis.security.webhook_keys import verify_tenant_signature


def get_container(request: Request) -> Container:
    container: Container = request.app.state.container
    return container


ContainerDep = Annotated[Container, Depends(get_container)]
TimestampHeader = Annotated[int | None, Header(alias="X-Aegis-Timestamp")]
SignatureHeader = Annotated[str | None, Header(alias="X-Aegis-Signature")]
OrganizationHeader = Annotated[str | None, Header(alias="X-Aegis-Organization")]
AUTH_FAILED: Final = "Invalid webhook HMAC signature"


async def authenticate_tenant(
    ctr: Container,
    organization: str | UUID | None,
    timestamp: int | None,
    signature: str | None,
    signed: bytes,
) -> TenantId:
    """Resolve and authenticate the calling tenant, or raise 401 without revealing why."""
    if organization is None or timestamp is None or signature is None:
        raise HTTPException(status_code=401, detail="Missing signature headers")
    try:
        org = organization if isinstance(organization, UUID) else UUID(organization)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=AUTH_FAILED) from exc
    try:
        # Stale requests are rejected before the lookup, so they never reveal org existence.
        check_timestamp_window(timestamp)
        keys = await ctr.tenant_keys.get_webhook_keys(org)
        # Unknown tenants still pay for a full verification against a key nobody holds.
        verify_tenant_signature(
            master_key=ctr.settings.webhook_master_key.get_secret_value(),
            keys=keys or WebhookKeyState(organization_id=org, current_version=1),
            timestamp=timestamp,
            signed=signed,
            provided_signature=signature,
            now=datetime.now(UTC),
        )
        if keys is None:
            raise SecurityViolationError(AUTH_FAILED)
    except SecurityViolationError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    return TenantId(org)


def canonical_get_payload(method: str, path: str, query: str) -> bytes:
    """Bytes signed for body-less requests: binds the signature to the exact resource."""
    return f"{method.upper()} {path}?{query}".encode()
