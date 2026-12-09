from __future__ import annotations


class AegisDomainError(Exception):
    """Base error for Aegis-FDE domain invariants."""


class IllegalTransitionError(AegisDomainError):
    """Raised when a WorkflowRun attempts an invalid FSM transition."""


class StepBudgetExceededError(AegisDomainError):
    """Raised when a workflow exceeds its bounded step ceiling."""


class RateLimitExceededError(AegisDomainError):
    """Raised when a tenant exhausts its Token Bucket budget."""


class SecurityViolationError(AegisDomainError):
    """Raised on invalid signatures, replay attempts, SSRF blocks, or policy breaches."""


class ProviderRateLimitError(AegisDomainError):
    """Raised when an upstream LLM provider returns HTTP 429."""


class ProviderUnavailableError(AegisDomainError):
    """Raised when an upstream LLM provider fails or circuit breaker is open."""


class ProviderTransientError(AegisDomainError):
    """Raised on retryable upstream failures: HTTP 5xx, timeouts, connection resets."""


class CircuitOpenError(ProviderUnavailableError):
    """Raised without any network call while the provider circuit breaker is open."""


class ConfigurationError(AegisDomainError):
    """Raised at startup when settings or wiring would violate a platform invariant."""


class IdempotencyConflictError(AegisDomainError):
    """Raised when an idempotency key is reused with a different request body."""


class InsecureDatabaseRoleError(AegisDomainError):
    """Raised when the app connects as a role that bypasses Row Level Security."""


class EmbeddingDimensionError(AegisDomainError):
    """Raised when an embedding is not exactly EMBEDDING_DIM finite float16-safe values."""


class ComplianceInputError(AegisDomainError):
    """Raised when an SBOM, evaluation or evidence input cannot be used (maps to 422)."""


class AdvisoryFeedUnavailableError(AegisDomainError):
    """Raised when OSV or the CISA KEV catalog cannot be read; compliance fails closed (503)."""
