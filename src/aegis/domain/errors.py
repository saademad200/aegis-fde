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
