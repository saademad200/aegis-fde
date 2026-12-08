from __future__ import annotations

import hashlib
import hmac
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class SignedAgentCard(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    protocol_version: Literal["a2a/1.0"] = "a2a/1.0"
    agent_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{2,63}$")
    organization_domain: str
    capabilities: tuple[str, ...]
    auth_scheme: Literal["oauth2_mtls", "hmac_signed_card"] = "hmac_signed_card"
    signature: str = ""

    def canonical_bytes(self) -> bytes:
        payload = self.model_dump(exclude={"signature"}, mode="json")
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign(self, secret: str) -> SignedAgentCard:
        sig = hmac.new(secret.encode("utf-8"), self.canonical_bytes(), hashlib.sha256).hexdigest()
        return self.model_copy(update={"signature": sig})

    def verify(self, secret: str) -> bool:
        expected = hmac.new(
            secret.encode("utf-8"), self.canonical_bytes(), hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(expected, self.signature)
