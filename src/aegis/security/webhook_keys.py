"""Per-tenant webhook keys derived from one master key (ADR-011).

    tenant_secret = "whsec_" + hex(HMAC-SHA256(master_key, label | org_uuid | version))

HMAC-SHA256 keyed with a high-entropy master key is a PRF, so derived keys are independent
per (tenant, version). Nothing secret is stored: a database dump reveals no keys, and a
tenant's key rotates by bumping its version. Verification order is chosen so responses do
not reveal whether an organization exists (see `tenant_auth.authenticate_tenant`).
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime
from typing import Final
from uuid import UUID

from aegis.domain.errors import SecurityViolationError
from aegis.domain.models import WebhookKeyState
from aegis.security.webhook import compute_webhook_signature

WEBHOOK_KEY_PREFIX: Final = "whsec_"
_DERIVATION_LABEL: Final = b"aegis/webhook-key/v1"


def derive_webhook_secret(master_key: str, organization_id: UUID, version: int) -> str:
    if version < 1:
        raise ValueError("webhook key version must be >= 1")
    info = b"|".join((_DERIVATION_LABEL, organization_id.bytes, version.to_bytes(4, "big")))
    digest = hmac.new(master_key.encode("utf-8"), info, hashlib.sha256).hexdigest()
    return f"{WEBHOOK_KEY_PREFIX}{digest}"


def verify_tenant_signature(
    *,
    master_key: str,
    keys: WebhookKeyState,
    timestamp: int,
    signed: bytes,
    provided_signature: str,
    now: datetime,
) -> int:
    """Return the key version that produced `provided_signature`, else raise.

    Every accepted version is compared (no early exit), so timing does not reveal which
    key matched. The caller checks the timestamp window first.
    """
    matched: int | None = None
    for version in keys.accepted_versions(now):
        secret = derive_webhook_secret(master_key, keys.organization_id, version)
        expected = compute_webhook_signature(secret, timestamp, signed)
        if hmac.compare_digest(expected, provided_signature) and matched is None:
            matched = version
    if matched is None:
        raise SecurityViolationError("Invalid webhook HMAC signature")
    return matched
