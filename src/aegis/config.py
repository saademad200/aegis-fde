"""Fail-fast settings, parsed once from the environment at the system boundary."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Final, Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from aegis.domain.errors import SecurityViolationError
from aegis.security.jws import Ed25519Signer, Jwk, b64url_encode, jwk_from_x

_DEV_WEBHOOK_MASTER_KEY = "dev-webhook-master-key-change-me"  # noqa: S105 - dev only
# Deterministic dev-only Ed25519 seed so local cards verify across restarts; refused in production.
_DEV_A2A_SEED = b64url_encode(hashlib.sha256(b"aegis/dev-a2a-signing-key").digest())
MIN_PRODUCTION_SECRET_LENGTH = 32
MIN_COMPLIANCE_REFRESH_S: Final = 900
# Public path that serves the dossier-signing public key (ADR-016), kept out of the A2A JWKS.
COMPLIANCE_JWKS_PATH: Final = "/api/v1/compliance/signing-jwks.json"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AEGIS_", env_file=".env", extra="ignore")

    env: Literal["local", "ci", "production"] = "local"

    # Storage (ADR-002 / ADR-006). Supabase: use the Session pooler (port 5432, IPv4-capable).
    storage_backend: Literal["memory", "postgres"] = "memory"
    database_url: SecretStr = SecretStr("postgresql://postgres:postgres@localhost:5432/aegis")
    db_pool_min_size: int = Field(default=1, ge=1, le=5)
    db_pool_max_size: int = Field(default=4, ge=1, le=10)

    # LLM + embeddings (Strategy pattern; ADR-006 free tier). `extractive` is the offline
    # default: no model, it quotes the best-matching passage. `fake` returns scripted output
    # for tests. The `fake` embedder hashes words, so offline retrieval matches words only.
    llm_provider: Literal["fake", "extractive", "ollama", "gemini"] = "extractive"
    embedding_provider: Literal["fake", "ollama", "gemini"] = "fake"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:7b"
    ollama_embed_model: str = "nomic-embed-text"
    gemini_api_key: SecretStr = SecretStr("")
    # Free-tier model ids change; confirm in AI Studio (aistudio.google.com/rate-limit).
    gemini_model: str = "gemini-2.5-flash-lite"
    gemini_embed_model: str = "gemini-embedding-001"
    # Free-tier prompts may be used to improve Google products: synthetic data only.
    gemini_synthetic_data_only: bool = False
    # Provider-wide request ceiling (Gemini quotas are per project, not per tenant).
    max_rpm: int = Field(default=12, ge=1, le=1000)
    # Per-tenant intake ceiling for the durable triage endpoint.
    intake_rpm_per_tenant: int = Field(default=60, ge=1, le=10_000)

    # Compliance evidence (ADR-013): read-only OSV + CISA KEV. "disabled" makes compile
    # requests fail with 503 rather than report "no findings". SBOMs ride in a signed JSON
    # body, so their cap is separate from the 64 KB triage cap.
    advisory_feed: Literal["live", "disabled"] = "live"
    compliance_max_body_bytes: int = Field(
        default=4 * 1024 * 1024, ge=64 * 1024, le=16 * 1024 * 1024
    )
    # Each compile fans out to OSV, so it has its own, tighter per-tenant budget.
    compliance_rpm_per_tenant: int = Field(default=6, ge=1, le=600)
    # Unattended re-checks (ADR-015): a watchlist whose dossier is older than this is
    # re-checked against fresh feeds by the background worker. 0 turns re-checks off.
    # The longest a new KEV listing can go unseen is this interval plus the 1 h KEV cache.
    compliance_refresh_interval_s: int = Field(default=6 * 3600, ge=0, le=7 * 86_400)
    compliance_refresh_batch: int = Field(default=10, ge=1, le=200)  # per pass, all tenants

    # Security. Per-tenant webhook keys are derived from this master key (ADR-011);
    # tenants receive their derived `whsec_...` key, never the master.
    webhook_master_key: SecretStr = SecretStr(_DEV_WEBHOOK_MASTER_KEY)
    tenant_key_cache_ttl_s: float = Field(default=30.0, gt=0.0, le=600.0)
    # A2A agent cards are Ed25519 JWS-signed (ADR-012). The key is a base64url 32-byte seed
    # (`scripts/a2a_keygen.py`); retired public keys (base64url `x`, JSON list in the env)
    # stay in the published JWKS while partners' caches roll over.
    a2a_signing_key: SecretStr = SecretStr("")
    a2a_retired_public_keys: tuple[str, ...] = ()
    a2a_agent_id: str = Field(default="aegis-fde-core", pattern=r"^[a-z][a-z0-9_-]{2,63}$")
    a2a_organization_domain: str = "aegis.local"
    # Compliance dossiers are signed with their own Ed25519 key (base64url 32-byte seed),
    # distinct from the A2A card key (ADR-016). Unset: dossiers are served unsigned and the
    # verify endpoint reports signed=false. Set it to make dossiers independently verifiable.
    dossier_signing_key: SecretStr = SecretStr("")
    console_token: SecretStr = SecretStr("")

    # Runtime.
    worker_enabled: bool = False
    worker_poll_interval_s: float = Field(default=2.0, gt=0.0, le=60.0)
    eval_scorecard_path: Path = Path("artifacts/eval_scorecard.json")

    @model_validator(mode="after")
    def _enforce_platform_invariants(self) -> Settings:
        if self.db_pool_min_size > self.db_pool_max_size:
            raise ValueError("db_pool_min_size must be <= db_pool_max_size")
        if 0 < self.compliance_refresh_interval_s < MIN_COMPLIANCE_REFRESH_S:
            raise ValueError(
                f"compliance_refresh_interval_s must be 0 (off) or at least "
                f"{MIN_COMPLIANCE_REFRESH_S} seconds: each re-check queries OSV"
            )

        if self.env == "production":
            master = self.webhook_master_key.get_secret_value()
            if master == _DEV_WEBHOOK_MASTER_KEY or len(master) < MIN_PRODUCTION_SECRET_LENGTH:
                raise ValueError(
                    "webhook_master_key must be a non-default secret of at least "
                    f"{MIN_PRODUCTION_SECRET_LENGTH} characters in production"
                )
            if self.a2a_signing_key.get_secret_value() in ("", _DEV_A2A_SEED):
                raise ValueError(
                    "a2a_signing_key must be set to a non-default Ed25519 seed in production "
                    "(generate one with scripts/a2a_keygen.py)"
                )
        self.a2a_signer()  # parse once at the boundary: malformed keys fail at startup
        self.dossier_signer()  # same: a malformed dossier-signing seed fails at startup
        self.a2a_retired_jwks()

        if "gemini" in (self.llm_provider, self.embedding_provider):
            if not self.gemini_synthetic_data_only:
                raise ValueError(
                    "Gemini free tier is synthetic-data-only: set "
                    "AEGIS_GEMINI_SYNTHETIC_DATA_ONLY=true to acknowledge, or use Ollama"
                )
            if not self.gemini_api_key.get_secret_value():
                raise ValueError("AEGIS_GEMINI_API_KEY is required for a Gemini provider")
        return self

    def a2a_signer(self) -> Ed25519Signer:
        return Ed25519Signer.from_b64url_seed(
            self.a2a_signing_key.get_secret_value() or _DEV_A2A_SEED
        )

    def dossier_signer(self) -> Ed25519Signer | None:
        """The dossier-signing key, or None when unset (dossiers served unsigned)."""
        seed = self.dossier_signing_key.get_secret_value()
        return Ed25519Signer.from_b64url_seed(seed) if seed else None

    def compliance_jwks_url(self) -> str:
        return f"https://{self.a2a_organization_domain}{COMPLIANCE_JWKS_PATH}"

    def a2a_retired_jwks(self) -> tuple[Jwk, ...]:
        try:
            return tuple(jwk_from_x(x) for x in self.a2a_retired_public_keys)
        except (SecurityViolationError, ValueError) as exc:
            raise ValueError(
                "a2a_retired_public_keys must be base64url Ed25519 public keys"
            ) from exc
