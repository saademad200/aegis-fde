"""Compliance tab of the operator console (ADR-005, ADR-014): SLA strip, traceability, exports.

Server-rendered and usable without JavaScript. Filters are a plain GET form, and htmx only
re-fetches the strip and table every 60 s so countdowns stay current. States are recomputed
from the stored deadlines at render time; nothing here calls a feed. Exports are the same
reproducible bytes the signed API serves.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Literal
from urllib.parse import urlencode
from uuid import UUID

from fastapi import APIRouter, Depends, Path, Request, Response
from fastapi.responses import HTMLResponse

from aegis.bootstrap import Container
from aegis.domain.compliance.clock import ClockState, humanize
from aegis.domain.compliance.countdown import ClockRow, clock_rows, state_counts
from aegis.domain.compliance.cvss import Severity
from aegis.domain.compliance.dossier import WATCHLIST_ID_PATTERN, ComplianceDossier
from aegis.domain.models import TenantId
from aegis.protocols.compliance_api import (
    dossier_file_name,
    dossier_signature,
    export_bytes,
    verified_dossier_or_404,
)
from aegis.protocols.console import HTMX_SRI, TEMPLATES, ConsoleContainer, require_console_auth

MAX_ROWS: Final = 200
# crimson: overdue or due within 72 h; amber: due within 14 d, or met late; emerald: met.
TONE: Final = {
    ClockState.OVERDUE: "bad",
    ClockState.DUE_SOON: "bad",
    ClockState.UPCOMING: "warn",
    ClockState.ON_TRACK: "neutral",
    ClockState.CLOCK_NOT_STARTED: "idle",
    ClockState.MET_LATE: "warn",
    ClockState.MET: "ok",
}
STATE_LABEL: Final = {
    ClockState.OVERDUE: "Overdue",
    ClockState.DUE_SOON: "Due < 72 h",
    ClockState.UPCOMING: "Due < 14 d",
    ClockState.ON_TRACK: "On track",
    ClockState.CLOCK_NOT_STARTED: "Needs input",
    ClockState.MET_LATE: "Met late",
    ClockState.MET: "Met",
}


@dataclass(frozen=True, slots=True)
class ClockFilter:
    state: ClockState | None = None
    severity: Severity | None = None
    kev: Literal["yes", "no"] | None = None
    q: str = ""

    @classmethod
    def parse(cls, params: Any) -> ClockFilter:
        """Lenient: an empty or unknown value means "any", so a stale link never errors."""
        state = params.get("state", "")
        severity = params.get("severity", "")
        kev = params.get("kev", "")
        return cls(
            state=ClockState(state) if state in ClockState.__members__ else None,
            severity=Severity(severity) if severity in Severity.__members__ else None,
            kev="yes" if kev == "yes" else "no" if kev == "no" else None,
            q=str(params.get("q", ""))[:100].strip().lower(),
        )

    def matches(self, row: ClockRow) -> bool:
        if self.state is not None and row.state is not self.state:
            return False
        if self.severity is not None and row.severity != self.severity.value:
            return False
        if self.kev is not None and row.kev != (self.kev == "yes"):
            return False
        haystack = f"{row.component_purl} {row.advisory_id} {row.rule_ref}".lower()
        return not self.q or self.q in haystack

    def query(self) -> str:
        pairs = {
            "state": self.state.value if self.state else "",
            "severity": self.severity.value if self.severity else "",
            "kev": self.kev or "",
            "q": self.q,
        }
        return urlencode({k: v for k, v in pairs.items() if v})


def _clock_context(dossier: ComplianceDossier, selected: ClockFilter) -> dict[str, Any]:
    now = datetime.now(UTC)
    rows = clock_rows(dossier, now)
    shown = [row for row in rows if selected.matches(row)]
    open_remaining = [
        row.seconds_remaining
        for row in rows
        if row.seconds_remaining is not None
        and row.seconds_remaining > 0
        and row.state not in (ClockState.MET, ClockState.MET_LATE)
    ]
    return {
        "counts": state_counts(rows),
        "rows": shown[:MAX_ROWS],
        "rows_matching": len(shown),
        "rows_total": len(rows),
        "max_rows": MAX_ROWS,
        "next_deadline": humanize(min(open_remaining)) if open_remaining else "-",
        "as_of": now.strftime("%Y-%m-%d %H:%M UTC"),
        "tone": {state.value: tone for state, tone in TONE.items()},
        "label": {state.value: text for state, text in STATE_LABEL.items()},
        "filter": selected,
        "filter_query": selected.query(),
    }


def recheck_note(ctr: Container) -> str:
    """How this dossier stays current (ADR-015), stated on the page next to its age."""
    interval = ctr.settings.compliance_refresh_interval_s
    if ctr.compliance_refresher is None or not ctr.settings.worker_enabled:
        return "Automatic re-checks are off: upload the SBOM again to refresh this dossier."
    every = f"{interval // 3600} h" if interval % 3600 == 0 else f"{interval // 60} min"
    return f"Re-checked against OSV and KEV every {every}; deadlines move only earlier."


def build_compliance_console_router() -> APIRouter:
    router = APIRouter(
        prefix="/console/{org_id}/compliance",
        dependencies=[Depends(require_console_auth)],
        include_in_schema=False,
    )

    @router.get("", response_class=HTMLResponse)
    async def watchlists_page(
        org_id: UUID, request: Request, ctr: ConsoleContainer
    ) -> HTMLResponse:
        watchlists = await ctr.compliance_repo.list_watchlists(TenantId(org_id))
        return TEMPLATES.TemplateResponse(
            request,
            "console/compliance_index.html",
            {
                "org_id": str(org_id),
                "htmx_sri": HTMX_SRI,
                "tab": "compliance",
                "watchlists": watchlists,
            },
        )

    @router.get("/{watchlist_id}", response_class=HTMLResponse)
    async def watchlist_page(
        org_id: UUID,
        request: Request,
        ctr: ConsoleContainer,
        watchlist_id: str = Path(pattern=WATCHLIST_ID_PATTERN),
    ) -> HTMLResponse:
        dossier, stored = await verified_dossier_or_404(ctr, TenantId(org_id), watchlist_id)
        context = _clock_context(dossier, ClockFilter.parse(request.query_params))
        context.update(
            {
                "org_id": str(org_id),
                "htmx_sri": HTMX_SRI,
                "tab": "compliance",
                "watchlist_id": watchlist_id,
                "dossier": dossier,
                "dossier_sha256": stored.dossier_sha256,
                "recheck_note": recheck_note(ctr),
                "severities": [s.value for s in Severity],
                "states": [s.value for s in ClockState],
            }
        )
        return TEMPLATES.TemplateResponse(request, "console/compliance_watchlist.html", context)

    @router.get("/{watchlist_id}/partials/clocks", response_class=HTMLResponse)
    async def clocks_partial(
        org_id: UUID,
        request: Request,
        ctr: ConsoleContainer,
        watchlist_id: str = Path(pattern=WATCHLIST_ID_PATTERN),
    ) -> HTMLResponse:
        dossier, _ = await verified_dossier_or_404(ctr, TenantId(org_id), watchlist_id)
        context = _clock_context(dossier, ClockFilter.parse(request.query_params))
        context.update({"org_id": str(org_id), "watchlist_id": watchlist_id})
        return TEMPLATES.TemplateResponse(request, "console/_compliance_clocks.html", context)

    @router.get("/{watchlist_id}/export/{fmt}")
    async def export(
        org_id: UUID,
        fmt: Literal["json", "md", "zip"],
        ctr: ConsoleContainer,
        watchlist_id: str = Path(pattern=WATCHLIST_ID_PATTERN),
    ) -> Response:
        dossier, stored = await verified_dossier_or_404(ctr, TenantId(org_id), watchlist_id)
        data, media_type = export_bytes(dossier, stored, fmt, dossier_signature(ctr, stored))
        return Response(
            data,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{dossier_file_name(stored, fmt)}"',
                "X-Aegis-Dossier-SHA256": stored.dossier_sha256,
            },
        )

    return router
