"""Compile a compliance dossier: SBOM -> public advisories -> finding ledger -> clocks -> evidence.

Application service over two ports (ADR-013, ADR-014, ADR-015). Its order is deliberate.
Inputs are parsed and validated before any network call. Feeds are read before any database
write, so a feed outage changes nothing. The ledger is updated before the dossier is built,
so detection times come from the durable record and never from this request.

`compile` serves a tenant upload. `refresh` replays a watchlist's stored source against fresh
feeds, unattended; it adds no evaluations (the ledger keeps the operator's) and saves only if
no upload landed while it ran.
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
    attested_artifact_ids,
    build_dossier,
    canonical_bytes,
    load_dossier,
    sha256_hex,
)
from aegis.domain.compliance.ledger import FindingObservation, StoredDossier, StoredFinding
from aegis.domain.compliance.profiles import (
    FedrampClass,
    Framework,
    FrameworkProfile,
    profile_for,
)
from aegis.domain.compliance.sbom import normalize_purl, parse_sbom, query_purl
from aegis.domain.compliance.watchlist import RefreshCandidate, WatchlistSource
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
        source = WatchlistSource(
            framework=request.framework,
            fedramp_class=request.fedramp_class,
            sbom=parse_sbom(request.sbom_json),
            evidence=dict(request.evidence or {}),
        )
        _check_evidence(source)
        now = self._clock()
        evaluations = self._index(request.evaluations, profile, now)
        compiled, used = await self._build(
            tenant, request.watchlist_id, profile, source, evaluations, now
        )
        await self._repository.save_dossier(
            tenant,
            self._stored(request.watchlist_id, compiled, now),
            source=source,
            findings_total=compiled.dossier.summary.findings_total,
            clocks_overdue=_overdue(compiled.dossier),
        )
        unmatched = tuple(f"{aid} @ {purl}" for purl, aid in sorted(set(evaluations) - used))
        return CompiledDossier(
            compiled.dossier, compiled.dossier_json, compiled.dossier_sha256, unmatched
        )

    async def apply_evaluation(
        self, tenant: TenantId, watchlist_id: str, evaluation: FindingEvaluation
    ) -> CompiledDossier | None:
        """Record one operator evaluation and recompile from the stored SBOM.

        Recording "early warning sent" no longer needs the whole SBOM resubmitted (ADR-016).
        The evaluation merges into the ledger (it can only tighten an obligation) and the
        dossier is rebuilt from the watchlist's stored source. None if the watchlist is
        unknown. Like an upload, it fails closed if a feed is unreachable.
        """
        found = await self._repository.watchlist_source(tenant, watchlist_id)
        if found is None:
            return None
        source, _revision = found
        profile = profile_for(source.framework, source.fedramp_class)
        now = self._clock()
        evaluations = self._index((evaluation,), profile, now)
        compiled, used = await self._build(tenant, watchlist_id, profile, source, evaluations, now)
        await self._repository.save_dossier(
            tenant,
            self._stored(watchlist_id, compiled, now),
            source=source,
            findings_total=compiled.dossier.summary.findings_total,
            clocks_overdue=_overdue(compiled.dossier),
        )
        unmatched = tuple(f"{aid} @ {purl}" for purl, aid in sorted(set(evaluations) - used))
        return CompiledDossier(
            compiled.dossier, compiled.dossier_json, compiled.dossier_sha256, unmatched
        )

    async def refresh(
        self, tenant: TenantId, candidate: RefreshCandidate
    ) -> CompiledDossier | None:
        """Re-check one watchlist. None if an upload superseded it while this ran."""
        source = candidate.source
        profile = profile_for(source.framework, source.fedramp_class)
        _check_evidence(source)  # before any feed call, like an upload
        now = self._clock()
        compiled, _ = await self._build(tenant, candidate.watchlist_id, profile, source, {}, now)
        saved = await self._repository.save_refreshed_dossier(
            tenant,
            self._stored(candidate.watchlist_id, compiled, now),
            revision=candidate.revision,
            findings_total=compiled.dossier.summary.findings_total,
            clocks_overdue=_overdue(compiled.dossier),
        )
        return compiled if saved else None

    async def _build(
        self,
        tenant: TenantId,
        watchlist_id: str,
        profile: FrameworkProfile,
        source: WatchlistSource,
        evaluations: Mapping[tuple[str, str], FindingEvaluation],
        now: datetime,
    ) -> tuple[CompiledDossier, set[tuple[str, str]]]:
        sbom = source.sbom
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

        previous = await self._previous(tenant, watchlist_id)
        ledger: Mapping[str, StoredFinding] = await self._repository.observe_findings(
            tenant, watchlist_id, observations, now=now
        )
        dossier = build_dossier(
            organization_id=tenant.value,
            watchlist_id=watchlist_id,
            profile=profile,
            sbom=sbom,
            lookup=lookup,
            ledger=ledger,
            evidence=source.evidence,
            now=now,
            previous=previous,
        )
        data = canonical_bytes(dossier)
        return CompiledDossier(dossier, data, sha256_hex(data), ()), used

    async def _previous(self, tenant: TenantId, watchlist_id: str) -> ComplianceDossier | None:
        """The last dossier, to date clock revisions against. Unverifiable: treat all as new."""
        try:
            found = await load_verified_dossier(self._repository, tenant, watchlist_id)
        except SecurityViolationError:
            return None
        return found[0] if found is not None else None

    @staticmethod
    def _stored(watchlist_id: str, compiled: CompiledDossier, now: datetime) -> StoredDossier:
        framework = compiled.dossier.profile.framework.value
        return StoredDossier(
            watchlist_id, framework, compiled.dossier_json, compiled.dossier_sha256, now
        )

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


def _check_evidence(source: WatchlistSource) -> None:
    unknown = sorted(set(source.evidence) - attested_artifact_ids(source.framework))
    if unknown:
        raise ComplianceInputError(f"Unknown evidence artifacts: {', '.join(unknown)}")


def _overdue(dossier: ComplianceDossier) -> int:
    return dossier.summary.clocks_by_state[ClockState.OVERDUE.value]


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
