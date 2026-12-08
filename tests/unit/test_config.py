from __future__ import annotations

import pytest
from pydantic import ValidationError

from aegis.config import Settings


def _settings(**kwargs: object) -> Settings:
    return Settings(_env_file=None, **kwargs)  # type: ignore[call-arg]


def test_production_rejects_dev_default_secrets() -> None:
    with pytest.raises(ValidationError, match="production"):
        _settings(env="production")


def test_production_rejects_short_secrets() -> None:
    with pytest.raises(ValidationError, match="at least 32"):
        _settings(env="production", webhook_master_key="x" * 31, a2a_signing_secret="y" * 40)


def test_production_accepts_strong_secrets() -> None:
    cfg = _settings(env="production", webhook_master_key="w" * 32, a2a_signing_secret="a" * 32)
    assert cfg.env == "production"


def test_gemini_requires_synthetic_data_acknowledgement() -> None:
    with pytest.raises(ValidationError, match="synthetic"):
        _settings(llm_provider="gemini", gemini_api_key="k")


def test_gemini_requires_api_key() -> None:
    with pytest.raises(ValidationError, match="API_KEY"):
        _settings(embedding_provider="gemini", gemini_synthetic_data_only=True)


def test_secrets_never_render_in_repr() -> None:
    cfg = _settings(webhook_master_key="super-secret-value")
    assert "super-secret-value" not in repr(cfg)


def test_pool_bounds_are_consistent() -> None:
    with pytest.raises(ValidationError, match="db_pool_min_size"):
        _settings(db_pool_min_size=5, db_pool_max_size=2)
