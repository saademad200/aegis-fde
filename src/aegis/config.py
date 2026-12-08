"""Fail-fast settings, parsed once from the environment at the system boundary."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_WEBHOOK_MASTER_KEY = "dev-webhook-master-key-change-me"  # noqa: S105 - dev only
_DEV_A2A_SECRET = "dev-a2a-secret-change-me"  # noqa: S105 - dev only, rejected in production
_DEV_SECRETS = frozenset({_DEV_WEBHOOK_MASTER_KEY, _DEV_A2A_SECRET})
MIN_PRODUCTION_SECRET_LENGTH = 32


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AEGIS_", env_file=".env", extra="ignore")

    env: Literal["local", "ci", "production"] = "local"

    # Storage (ADR-002 / ADR-006). Supabase: use the Session pooler (port 5432, IPv4-capable).
    storage_backend: Literal["memory", "postgres"] = "memory"
    database_url: SecretStr = SecretStr("postgresql://postgres:postgres@localhost:5432/aegis")
    db_pool_min_size: int = Field(default=1, ge=1, le=5)
    db_pool_max_size: int = Field(default=4, ge=1, le=10)

    # LLM + embeddings (Strategy pattern; ADR-006 free tier).
    llm_provider: Literal["fake", "ollama", "gemini"] = "fake"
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

    # Security. Per-tenant webhook keys are derived from this master key (ADR-011);
    # tenants receive their derived `whsec_...` key, never the master.
    webhook_master_key: SecretStr = SecretStr(_DEV_WEBHOOK_MASTER_KEY)
    tenant_key_cache_ttl_s: float = Field(default=30.0, gt=0.0, le=600.0)
    a2a_signing_secret: SecretStr = SecretStr(_DEV_A2A_SECRET)
    console_token: SecretStr = SecretStr("")

    # Runtime.
    worker_enabled: bool = False
    worker_poll_interval_s: float = Field(default=2.0, gt=0.0, le=60.0)
    eval_scorecard_path: Path = Path("artifacts/eval_scorecard.json")

    @model_validator(mode="after")
    def _enforce_platform_invariants(self) -> Settings:
        if self.db_pool_min_size > self.db_pool_max_size:
            raise ValueError("db_pool_min_size must be <= db_pool_max_size")

        if self.env == "production":
            for name, secret in (
                ("webhook_master_key", self.webhook_master_key),
                ("a2a_signing_secret", self.a2a_signing_secret),
            ):
                value = secret.get_secret_value()
                if value in _DEV_SECRETS or len(value) < MIN_PRODUCTION_SECRET_LENGTH:
                    raise ValueError(
                        f"{name} must be a non-default secret of at least "
                        f"{MIN_PRODUCTION_SECRET_LENGTH} characters in production"
                    )

        if "gemini" in (self.llm_provider, self.embedding_provider):
            if not self.gemini_synthetic_data_only:
                raise ValueError(
                    "Gemini free tier is synthetic-data-only: set "
                    "AEGIS_GEMINI_SYNTHETIC_DATA_ONLY=true to acknowledge, or use Ollama"
                )
            if not self.gemini_api_key.get_secret_value():
                raise ValueError("AEGIS_GEMINI_API_KEY is required for a Gemini provider")
        return self
