"""What a watchlist is compiled from, kept so it can be re-checked unattended (ADR-015).

An upload stores its parsed SBOM, framework and evidence attestations next to the dossier.
Operator evaluations live in the finding ledger and carry forward on their own. A re-check
replays the stored source against fresh OSV and KEV data, so a vulnerability published, or
a CVE added to KEV, after the upload starts its clocks without the tenant posting again.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

from pydantic import TypeAdapter

from aegis.domain.compliance.dossier import EvidenceAttestation
from aegis.domain.compliance.profiles import FedrampClass, Framework
from aegis.domain.compliance.sbom import Sbom

_EVIDENCE: Final = TypeAdapter(dict[str, EvidenceAttestation])


@dataclass(frozen=True, slots=True)
class WatchlistSource:
    framework: Framework
    fedramp_class: FedrampClass | None
    sbom: Sbom
    evidence: Mapping[str, EvidenceAttestation]

    def sbom_document(self) -> dict[str, Any]:
        """The parsed SBOM (components and document hash), not the uploaded bytes."""
        return self.sbom.model_dump(mode="json")

    def evidence_document(self) -> dict[str, Any]:
        document: dict[str, Any] = _EVIDENCE.dump_python(dict(self.evidence), mode="json")
        return document

    @classmethod
    def parse(
        cls,
        *,
        framework: str,
        fedramp_class: str | None,
        sbom_document: object,
        evidence_document: object,
    ) -> WatchlistSource:
        return cls(
            framework=Framework(framework),
            fedramp_class=FedrampClass(fedramp_class) if fedramp_class else None,
            sbom=Sbom.model_validate(sbom_document),
            evidence=_EVIDENCE.validate_python(evidence_document),
        )


@dataclass(frozen=True, slots=True)
class RefreshCandidate:
    """A watchlist whose latest dossier is old enough to re-check.

    `revision` counts uploads. A re-check saves only if no upload landed while it ran, so a
    slow re-check can never replace a newer SBOM's dossier with one built from the old SBOM.
    """

    watchlist_id: str
    source: WatchlistSource
    revision: int
    generated_at: datetime
