from __future__ import annotations

from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AEGIS_", env_file=".env", extra="ignore")

    env: Literal["local", "ci", "production"] = "local"
    database_url: str = "postgresql://postgres:postgres@localhost:5432/aegis"
    llm_provider: Literal["fake", "ollama", "gemini"] = "fake"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:7b"
    gemini_api_key: str = ""
    # Dev-only placeholders; production must override (guard: plan Task 1).
    webhook_secret: str = "dev-webhook-secret-change-me"  # noqa: S105
    a2a_signing_secret: str = "dev-a2a-secret-change-me"  # noqa: S105
    max_rpm: int = Field(default=12, ge=1, le=1000)
