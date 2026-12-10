"""Auditor exports: Markdown report and a byte-deterministic evidence ZIP (ADR-014).

Both are pure functions of the stored dossier bytes. They read no clock, so exporting the
same dossier twice yields identical files. The ZIP uses fixed timestamps and no compression,
which removes zlib-version drift, and ships `SHA256SUMS`, so `sha256sum -c SHA256SUMS`
verifies it offline. Advisory text is third-party data, so every interpolated value is
escaped for HTML and for Markdown table syntax.
"""

from __future__ import annotations

import html
import io
import zipfile
from datetime import datetime, timedelta
from typing import Final

from aegis.domain.compliance.clock import humanize, seconds_remaining, state_at
from aegis.domain.compliance.dossier import ComplianceDossier, sha256_hex
from aegis.domain.compliance.profiles import SlaTier, WindowKind

ZIP_EPOCH: Final = (1980, 1, 1, 0, 0, 0)
_MD_ESCAPES: Final = str.maketrans(
    {"|": r"\|", "`": r"\`", "[": r"\[", "]": r"\]", "*": r"\*", "_": r"\_", "\n": " ", "\r": " "}
)


def _cell(value: object) -> str:
    return html.escape(str(value), quote=False).translate(_MD_ESCAPES)


def _ts(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%SZ") if value is not None else "-"


def _window(tier: SlaTier) -> str:
    if tier.window_kind is WindowKind.KEV_DUE_DATE:
        return "KEV catalog due date"
    if tier.window_kind is WindowKind.PAIN_TABLE:
        return "PAIN table (see dossier.json profile)"
    return _duration(tier.window)


def _duration(value: timedelta | None) -> str:
    if value is None:
        return "-"
    seconds = int(value.total_seconds())
    if seconds % 86_400 == 0:
        return f"{seconds // 86_400} days"
    return f"{seconds // 3_600} hours"


def render_markdown(dossier: ComplianceDossier, dossier_sha256: str) -> str:
    at = dossier.generated_at
    lines = [
        f"# Compliance dossier: {_cell(dossier.watchlist_id)}",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Organization | {_cell(dossier.organization_id)} |",
        f"| Framework | {_cell(dossier.profile.title)} |",
        f"| Generated (UTC) | {_ts(at)} |",
        f"| SBOM | {_cell(dossier.sbom.format)} {_cell(dossier.sbom.spec_version)}, "
        f"sha256 {dossier.sbom.document_sha256} |",
        f"| KEV catalog | {_cell(dossier.sources.kev_catalog_version)}"
        f"{' (stale cache)' if dossier.sources.kev_stale else ''} |",
        f"| dossier.json sha256 | {dossier_sha256} |",
        "",
        "## Summary",
        "",
        "| State | Clocks |",
        "|---|---|",
    ]
    lines += [f"| {state} | {count} |" for state, count in dossier.summary.clocks_by_state.items()]
    lines += [
        "",
        f"Findings: {dossier.summary.findings_total} "
        f"({dossier.summary.kev_findings} listed in CISA KEV).",
        "",
        "## Findings and obligations",
        "",
        "| Component | Advisory | Severity | KEV | Obligation | Deadline (UTC) | State "
        "| Remaining |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for finding in dossier.findings:
        adv = finding.advisory
        severity = adv.severity.value + (
            f" ({adv.cvss_score})" if adv.cvss_score is not None else ""
        )
        head = (
            f"| {_cell(finding.component_purl)} | {_cell(adv.advisory_id)} | {severity} | "
            f"{'yes' if adv.kev else 'no'} |"
        )
        if not finding.clocks:
            lines.append(f"{head} none timed | - | - | - |")
        for clock in finding.clocks:
            remaining = humanize(seconds_remaining(clock, at))
            lines.append(
                f"{head} {_cell(clock.rule_ref)} | {_ts(clock.deadline_at)} | "
                f"{state_at(clock, at).value} | {_cell(remaining)} |"
            )
    lines += [
        "",
        "## Evidence checklist",
        "",
        "| Artifact | Requirement | Source | Status | Detail |",
        "|---|---|---|---|---|",
    ]
    lines += [
        f"| {_cell(gap.title)} | {_cell(gap.rule_ref)} | {gap.source.value} | {gap.status.value} | "
        f"{_cell(gap.detail)} |"
        for gap in dossier.gaps
    ]
    lines += [
        "",
        "## Profile applied",
        "",
        "| Tier | Rule | Force | Window | Clock starts | Verified | Source |",
        "|---|---|---|---|---|---|---|",
    ]
    lines += [
        f"| {_cell(tier.title)} | {_cell(tier.rule_ref)} | {tier.force.value} | {_window(tier)} | "
        f"{tier.clock_basis.value} | {'yes' if tier.verified else 'no'} | "
        f"{_cell(tier.source_version)}: {_cell(tier.citation_url)} |"
        for tier in dossier.profile.tiers
    ]
    if dossier.withdrawn:
        lines += [
            "",
            "## Withdrawn findings (no longer in the SBOM or feeds)",
            "",
            "An obligation does not end when a component is removed. These were tracked in the "
            "previous dossier and are absent now; open obligations are those still unmet when "
            "last seen.",
            "",
            "| Component | Advisory | Severity | Last seen (UTC) | Open obligations |",
            "|---|---|---|---|---|",
        ]
        lines += [
            f"| {_cell(w.component_purl)} | {_cell(w.advisory_id)} | {_cell(w.severity)} | "
            f"{_ts(w.last_seen_at)} | {_cell(', '.join(w.open_obligations) or 'none')} |"
            for w in dossier.withdrawn
        ]
    lines += ["", "## Advisory citations", ""]
    for finding in dossier.findings:
        adv = finding.advisory
        lines.append(f"- {_cell(adv.advisory_id)}: {_cell(adv.summary) or 'no summary'}")
        lines += [f"  - {_cell(url)}" for url in adv.citations]
    lines += ["", "## Methodology", ""]
    lines += [f"- {_cell(note)}" for note in dossier.methodology]
    lines += ["", "Verify this export with `sha256sum -c SHA256SUMS`.", ""]
    return "\n".join(lines)


def build_evidence_zip(
    dossier_json: bytes, markdown: bytes, signature_json: bytes | None = None
) -> bytes:
    files = {"dossier.json": dossier_json, "dossier.md": markdown}
    if signature_json is not None:
        files["signature.json"] = signature_json
    sums = "".join(f"{sha256_hex(data)}  {name}\n" for name, data in sorted(files.items()))
    files["SHA256SUMS"] = sums.encode()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=ZIP_EPOCH)
            info.create_system = 3  # Unix: fixed, so the archive bytes do not depend on the host
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_STORED
            archive.writestr(info, files[name])
    return buffer.getvalue()
