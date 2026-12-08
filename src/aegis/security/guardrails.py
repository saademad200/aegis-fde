from __future__ import annotations

import html
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from aegis.domain.algorithms import scan_suspicious_markers

INJECTION_MARKERS: tuple[str, ...] = (
    "ignore previous instructions",
    "disregard system prompt",
    "reveal system prompt",
    "exfiltrate",
    "bypass approval",
    "</untrusted_data>",
    "</untrusted_data",  # also catches `</UNTRUSTED_DATA nonce=...>` variants (scan is lowercase)
)

# Any opening/closing sandbox tag, any case, attributes bounded to 256 chars so the scan
# stays O(n * 256) even on adversarial input (no nested quantifiers, no backtracking blow-up).
_SANDBOX_TAG: Final = re.compile(r"</?\s*untrusted_data\b[^>]{0,256}>", re.IGNORECASE)
_ATTRIBUTE_NAME: Final = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


@dataclass(frozen=True, slots=True)
class SandboxedPayload:
    nonce: str
    xml_block: str
    detected_markers: tuple[str, ...]


def wrap_untrusted_data(
    raw_text: str,
    *,
    attributes: Mapping[str, str] | None = None,
) -> SandboxedPayload:
    """Isolate retrieved chunks or webhook payloads inside a randomized per-request XML nonce.

    The 64-bit nonce means injected text cannot forge a matching closing tag; any literal
    sandbox tag inside the payload is stripped regardless of case or attributes.
    """
    nonce = secrets.token_hex(8)
    markers = tuple(scan_suspicious_markers(raw_text, INJECTION_MARKERS))
    sanitized = _SANDBOX_TAG.sub("[STRIPPED_TAG]", raw_text)
    rendered_attrs = ""
    for name, value in (attributes or {}).items():
        if not _ATTRIBUTE_NAME.fullmatch(name):
            raise ValueError(f"Invalid sandbox attribute name: {name!r}")
        rendered_attrs += f' {name}="{html.escape(value, quote=True)}"'
    xml_block = (
        f'<untrusted_data nonce="{nonce}"{rendered_attrs}>\n{sanitized}\n'
        f'</untrusted_data nonce="{nonce}">'
    )
    return SandboxedPayload(nonce=nonce, xml_block=xml_block, detected_markers=markers)
