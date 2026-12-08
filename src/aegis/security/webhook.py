from __future__ import annotations

import hashlib
import hmac
import time

from aegis.domain.errors import SecurityViolationError

DEFAULT_REPLAY_WINDOW_SECONDS = 300


def compute_webhook_signature(secret: str, timestamp: int, raw_body: bytes) -> str:
    signed_payload = f"{timestamp}.".encode() + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"v1={digest}"


def verify_webhook_signature(
    *,
    secret: str,
    timestamp: int,
    raw_body: bytes,
    provided_signature: str,
    now: int | None = None,
    max_skew_seconds: int = DEFAULT_REPLAY_WINDOW_SECONDS,
) -> None:
    """Verify HMAC-SHA256 webhook signature using timing-safe comparison and replay window."""
    current_ts = int(time.time()) if now is None else now
    if abs(current_ts - timestamp) > max_skew_seconds:
        raise SecurityViolationError("Webhook timestamp outside permitted replay window")

    expected = compute_webhook_signature(secret, timestamp, raw_body)
    if not hmac.compare_digest(expected, provided_signature):
        raise SecurityViolationError("Invalid webhook HMAC signature")
