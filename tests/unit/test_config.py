from __future__ import annotations

import pytest
from pydantic import ValidationError

from aegis.config import _DEV_A2A_SEED, Settings
from aegis.security.jws import b64url_encode


def _settings(**kwargs: object) -> Settings:
    return Settings(_env_file=None, **kwargs)  # type: ignore[call-arg]


def test_production_rejects_dev_default_secrets() -> None:
    with pytest.raises(ValidationError, match="production"):
        _settings(env="production")


STRONG_SEED = b64url_encode(bytes(range(32)))


def test_production_rejects_short_secrets() -> None:
    with pytest.raises(ValidationError, match="at least 32"):
        _settings(env="production", webhook_master_key="x" * 31, a2a_signing_key=STRONG_SEED)


def test_production_accepts_strong_secrets() -> None:
    cfg = _settings(env="production", webhook_master_key="w" * 32, a2a_signing_key=STRONG_SEED)
    assert cfg.env == "production"
    assert cfg.a2a_signer().jwk.x != _settings().a2a_signer().jwk.x


@pytest.mark.parametrize("key", ["", _DEV_A2A_SEED])
def test_production_requires_a_real_a2a_signing_key(key: str) -> None:
    with pytest.raises(ValidationError, match="a2a_signing_key"):
        _settings(env="production", webhook_master_key="w" * 32, a2a_signing_key=key)


@pytest.mark.parametrize(
    "overrides",
    [
        {"a2a_signing_key": "not-a-seed"},
        {"a2a_signing_key": b64url_encode(b"too short")},
        {"a2a_retired_public_keys": ("not-a-key",)},
    ],
)
def test_malformed_a2a_keys_fail_at_startup(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        _settings(**overrides)


def test_local_dev_key_is_stable_across_instances() -> None:
    assert _settings().a2a_signer().kid == _settings().a2a_signer().kid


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
