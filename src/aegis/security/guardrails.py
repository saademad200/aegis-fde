from __future__ import annotations

import secrets
from dataclasses import dataclass

from aegis.domain.algorithms import scan_suspicious_markers

INJECTION_MARKERS: tuple[str, ...] = (
    "ignore previous instructions",
    "disregard system prompt",
    "reveal system prompt",
    "exfiltrate",
    "bypass approval",
    "</untrusted_data>",
)


@dataclass(frozen=True, slots=True)
class SandboxedPayload:
    nonce: str
    xml_block: str
    detected_markers: tuple[str, ...]


def wrap_untrusted_data(raw_text: str) -> SandboxedPayload:
    """Isolate retrieved chunks or webhook payloads inside a randomized per-request XML nonce."""
    nonce = secrets.token_hex(8)
    markers = tuple(scan_suspicious_markers(raw_text, INJECTION_MARKERS))
    sanitized = raw_text.replace("</untrusted_data>", "[STRIPPED_TAG]")
    xml_block = f'<untrusted_data nonce="{nonce}">\n{sanitized}\n</untrusted_data nonce="{nonce}">'
    return SandboxedPayload(nonce=nonce, xml_block=xml_block, detected_markers=markers)
