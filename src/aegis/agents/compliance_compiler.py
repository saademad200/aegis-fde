"""Compile a compliance dossier: SBOM -> public advisories -> finding ledger -> clocks -> evidence.

Application service over two ports (ADR-013, ADR-014). Its order is deliberate. Inputs are
parsed and validated before any network call. Feeds are read before any database write, so a
feed outage changes nothing. The ledger is updated before the dossier is built, so detection
times come from the durable record and never from this request.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from aegis.domain.compliance.clock import ClockState, FindingEvaluation, finding_id
from aegis.domain.compliance.clock import validate_evaluation as check_evaluation
from aegis.domain.compliance.dossier import (
    ComplianceDossier,
    EvidenceAttestation,
    build_dossier,
    canonical_bytes,
    load_dossier,
    sha256_hex,
)
from aegis.domain.compliance.ledger import FindingObservation, StoredDossier
from aegis.domain.compliance.profiles import (
    FedrampClass,
    Framework,
    FrameworkProfile,
    profile_for,
)
from aegis.domain.compliance.sbom import normalize_purl, parse_sbom, query_purl
from aegis.domain.errors import ComplianceInputError, SecurityViolationError
from aegis.domain.models import TenantId
from aegis.ports.interfaces import AdvisoryFeed, ComplianceRepository


@dataclass(frozen=True, slots=True)
class DossierRequest:
    watchlist_id: str
    framework: Framework
    fedramp_class: FedrampClass | None
    sbom_json: str
    evaluations: Sequence[FindingEvaluation] = ()
    evidence: Mapping[str, EvidenceAttestation] | None = None


@dataclass(frozen=True, slots=True)
class CompiledDossier:
    dossier: ComplianceDossier
    dossier_json: bytes
    dossier_sha256: str
    unmatched_evaluations: tuple[str, ...]


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ComplianceCompiler:
    def __init__(
        self,
        feed: AdvisoryFeed,
        repository: ComplianceRepository,
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._feed = feed
        self._repository = repository
        self._clock = clock

    async def compile(self, tenant: TenantId, request: DossierRequest) -> CompiledDossier:
        profile = profile_for(request.framework, request.fedramp_class)
        sbom = parse_sbom(request.sbom_json)
        now = self._clock()
        evaluations = self._index(request.evaluations, profile, now)

        purls = sorted({p for p in (query_purl(c) for c in sbom.components) if p is not None})
        lookup = await self._feed.lookup(purls)  # may raise: nothing has been written yet

        used: set[tuple[str, str]] = set()
        observations: list[FindingObservation] = []
        for match in lookup.matches:
            advisory, purl = match.advisory, match.component_purl
            key = next(
                (
                    (purl, name)
                    for name in (advisory.advisory_id, *advisory.aliases)
                    if (purl, name) in evaluations
                ),
                None,
            )
            evaluation = evaluations[key] if key is not None else None
            if key is not None:
                used.add(key)
            hints = (
                [ts for ts in (evaluation.detected_at, evaluation.evaluated_at) if ts]
                if evaluation is not None
                else []
            )
            observations.append(
                FindingObservation(
                    finding_id=finding_id(purl, advisory.advisory_id),
                    component_purl=purl,
                    advisory_id=advisory.advisory_id,
                    alias_finding_ids=tuple(sorted(finding_id(purl, a) for a in advisory.aliases)),
                    detected_hint=min(hints) if hints else None,
                    evaluation=evaluation,
                )
            )

        ledger = await self._repository.observe_findings(
            tenant, request.watchlist_id, observations, now=now
        )
        dossier = build_dossier(
            organization_id=tenant.value,
            watchlist_id=request.watchlist_id,
            profile=profile,
            sbom=sbom,
            lookup=lookup,
            ledger=ledger,
            evidence=request.evidence or {},
            now=now,
        )
        data = canonical_bytes(dossier)
        digest = sha256_hex(data)
        await self._repository.save_dossier(
            tenant,
            StoredDossier(request.watchlist_id, profile.framework.value, data, digest, now),
            sbom_sha256=sbom.document_sha256,
            findings_total=dossier.summary.findings_total,
            clocks_overdue=dossier.summary.clocks_by_state[ClockState.OVERDUE.value],
        )
        unmatched = tuple(f"{aid} @ {purl}" for purl, aid in sorted(set(evaluations) - used))
        return CompiledDossier(dossier, data, digest, unmatched)

    @staticmethod
    def _index(
        evaluations: Sequence[FindingEvaluation], profile: FrameworkProfile, now: datetime
    ) -> dict[tuple[str, str], FindingEvaluation]:
        indexed: dict[tuple[str, str], FindingEvaluation] = {}
        for evaluation in evaluations:
            check_evaluation(evaluation, profile, now)
            purl = normalize_purl(evaluation.component_purl) or evaluation.component_purl
            key = (purl, evaluation.advisory_id)
            if key in indexed:
                raise ComplianceInputError(
                    f"Duplicate evaluation for {evaluation.advisory_id} @ {purl}"
                )
            indexed[key] = evaluation
        return indexed


async def load_verified_dossier(
    repository: ComplianceRepository, tenant: TenantId, watchlist_id: str
) -> tuple[ComplianceDossier, StoredDossier] | None:
    """The latest stored dossier, refused if its bytes no longer match the recorded hash."""
    stored = await repository.latest_dossier(tenant, watchlist_id)
    if stored is None:
        return None
    if sha256_hex(stored.dossier_json) != stored.dossier_sha256:
        raise SecurityViolationError("Stored dossier does not match its recorded SHA-256")
    return load_dossier(stored.dossier_json), stored
