"""Parse CycloneDX and SPDX 2.x JSON SBOMs into one component list (ADR-013).

SBOMs are third-party standard documents with hundreds of optional fields, so the boundary
models read only what matching needs (`name`, `version`, `purl`, `bom-ref`/`SPDXID`) and
ignore the rest. The SHA-256 of the exact submitted text is recorded, binding every dossier to
the document it was computed from. Nesting depth and component count are capped, and the
component tree is walked with an explicit stack, so no input can exhaust the recursion limit.
"""

from __future__ import annotations

import hashlib
import json
import re
from enum import StrEnum
from typing import Any, Final
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from aegis.domain.errors import ComplianceInputError

MAX_SBOM_COMPONENTS: Final = 5_000
MAX_NESTING: Final = 32
CYCLONEDX_VERSIONS: Final = frozenset({"1.2", "1.3", "1.4", "1.5", "1.6"})
SPDX_VERSIONS: Final = frozenset({"SPDX-2.2", "SPDX-2.3"})

# pkg:type/namespace/name@version?qualifiers#subpath  (https://github.com/package-url/purl-spec)
_PURL_RE: Final = re.compile(
    r"^pkg:(?P<type>[A-Za-z][A-Za-z0-9.+-]*)/(?P<path>[^@?#]+)"
    r"(?:@(?P<version>[^?#]+))?(?:\?[^#]*)?(?:#.*)?$"
)
_PYPI_NAME_SEP: Final = re.compile(r"[-_.]+")


class SbomFormat(StrEnum):
    CYCLONEDX = "CycloneDX"
    SPDX = "SPDX"


class SbomComponent(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    version: str | None
    purl: str | None
    bom_ref: str


class Sbom(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    format: SbomFormat
    spec_version: str
    document_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    components: tuple[SbomComponent, ...]


class _CycloneDxComponentIn(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    name: str = Field(min_length=1, max_length=512)
    version: str | None = Field(default=None, max_length=256)
    purl: str | None = Field(default=None, max_length=2048)
    bom_ref: str | None = Field(default=None, alias="bom-ref", max_length=1024)


class _SpdxExternalRefIn(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    reference_type: str = Field(alias="referenceType", max_length=128)
    reference_locator: str = Field(alias="referenceLocator", max_length=2048)


class _SpdxPackageIn(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    spdx_id: str = Field(alias="SPDXID", min_length=1, max_length=1024)
    name: str = Field(min_length=1, max_length=512)
    version_info: str | None = Field(default=None, alias="versionInfo", max_length=256)
    external_refs: list[_SpdxExternalRefIn] = Field(
        default_factory=list, alias="externalRefs", max_length=64
    )


def parse_sbom(text: str) -> Sbom:
    """Parse one SBOM document. Raises ComplianceInputError without echoing the input."""
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    try:
        doc = json.loads(text.removeprefix("\ufeff"))
    except (ValueError, RecursionError) as exc:
        raise ComplianceInputError("SBOM is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise ComplianceInputError("SBOM must be a JSON object")

    if doc.get("bomFormat") == "CycloneDX":
        spec = doc.get("specVersion")
        if not isinstance(spec, str) or spec not in CYCLONEDX_VERSIONS:
            raise ComplianceInputError("Unsupported CycloneDX specVersion; expected 1.2 to 1.6")
        return Sbom(
            format=SbomFormat.CYCLONEDX,
            spec_version=spec,
            document_sha256=digest,
            components=_cyclonedx_components(doc),
        )
    spdx_version = doc.get("spdxVersion")
    if isinstance(spdx_version, str):
        if spdx_version not in SPDX_VERSIONS:
            raise ComplianceInputError("Unsupported spdxVersion; expected SPDX-2.2 or SPDX-2.3")
        return Sbom(
            format=SbomFormat.SPDX,
            spec_version=spdx_version,
            document_sha256=digest,
            components=_spdx_components(doc),
        )
    if "@context" in doc:
        raise ComplianceInputError("SPDX 3 JSON-LD is not supported yet; export SPDX 2.3 JSON")
    raise ComplianceInputError(
        "Unrecognised SBOM: expected CycloneDX JSON (bomFormat) or SPDX 2.x JSON (spdxVersion)"
    )


def query_purl(component: SbomComponent) -> str | None:
    """The versioned purl OSV can match exactly: qualifiers and subpath dropped; else None."""
    if not component.purl:
        return None
    return normalize_purl(component.purl, fallback_version=component.version)


def normalize_purl(purl: str, *, fallback_version: str | None = None) -> str | None:
    """`pkg:type/path@version` with a lower-cased type, or None if unversioned or malformed."""
    match = _PURL_RE.match(purl.strip())
    if match is None:
        return None
    version = match["version"] or fallback_version
    if not version:
        return None
    return f"pkg:{match['type'].lower()}/{match['path']}@{version}"


def purl_package_name(purl: str) -> str | None:
    """Ecosystem-style package name from a purl (maven `group:artifact`, npm `@scope/name`)."""
    match = _PURL_RE.match(purl)
    if match is None:
        return None
    kind = match["type"].lower()
    segments = [unquote(segment) for segment in match["path"].split("/") if segment]
    if not segments:
        return None
    if kind == "maven" and len(segments) >= 2:
        name = f"{'/'.join(segments[:-1])}:{segments[-1]}"
    elif kind in {"golang", "npm", "composer", "github"}:
        name = "/".join(segments)
    else:
        name = segments[-1]
    return normalize_package_name(kind, name)


def normalize_package_name(kind: str, name: str) -> str:
    lowered = name.strip().lower()
    return _PYPI_NAME_SEP.sub("-", lowered) if kind == "pypi" else lowered


def _as_list(value: Any, what: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ComplianceInputError(f"{what} must be a JSON array")
    return value


def _cyclonedx_components(doc: dict[str, Any]) -> tuple[SbomComponent, ...]:
    out: list[SbomComponent] = []
    roots = _as_list(doc.get("components"), "components")
    stack: list[tuple[Any, int]] = [(item, 1) for item in reversed(roots)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_NESTING:
            raise ComplianceInputError(f"CycloneDX components nest deeper than {MAX_NESTING}")
        if not isinstance(item, dict):
            raise ComplianceInputError("Each CycloneDX component must be a JSON object")
        try:
            parsed = _CycloneDxComponentIn.model_validate(item)
        except ValidationError as exc:
            raise ComplianceInputError(f"Invalid CycloneDX component #{len(out) + 1}") from exc
        out.append(
            SbomComponent(
                name=parsed.name,
                version=parsed.version or None,
                purl=parsed.purl or None,
                bom_ref=parsed.bom_ref or f"component-{len(out) + 1}",
            )
        )
        if len(out) > MAX_SBOM_COMPONENTS:
            raise ComplianceInputError(f"SBOM exceeds {MAX_SBOM_COMPONENTS} components")
        children = _as_list(item.get("components"), "components")
        stack.extend((child, depth + 1) for child in reversed(children))
    return tuple(out)


def _spdx_components(doc: dict[str, Any]) -> tuple[SbomComponent, ...]:
    packages = _as_list(doc.get("packages"), "packages")
    if len(packages) > MAX_SBOM_COMPONENTS:
        raise ComplianceInputError(f"SBOM exceeds {MAX_SBOM_COMPONENTS} components")
    out: list[SbomComponent] = []
    for index, item in enumerate(packages, start=1):
        if not isinstance(item, dict):
            raise ComplianceInputError("Each SPDX package must be a JSON object")
        try:
            parsed = _SpdxPackageIn.model_validate(item)
        except ValidationError as exc:
            raise ComplianceInputError(f"Invalid SPDX package #{index}") from exc
        purl = next(
            (ref.reference_locator for ref in parsed.external_refs if ref.reference_type == "purl"),
            None,
        )
        out.append(
            SbomComponent(
                name=parsed.name,
                version=parsed.version_info or None,
                purl=purl,
                bom_ref=parsed.spdx_id,
            )
        )
    return tuple(out)
