"""CVSS v3.0/v3.1 base score from a vector string (FIRST CVSS v3.1 specification, section 7).

OSV publishes CVSS vectors, not scores. Computing the score here keeps severity a pure,
reproducible function of the advisory record. v3.0 vectors use the v3.1 Roundup function,
which only removes floating-point artefacts. CVSS v4 and v2 vectors return None; the caller
then falls back to the advisory's own severity label.
"""

from __future__ import annotations

import math
from enum import StrEnum
from typing import Final

_AV: Final = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC: Final = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED: Final = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED: Final = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI: Final = {"N": 0.85, "R": 0.62}
_CIA: Final = {"H": 0.56, "L": 0.22, "N": 0.0}
_SCOPE: Final = frozenset({"U", "C"})
_BASE_METRICS: Final = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
# Temporal and environmental metrics may appear in a vector; they do not affect the base score.
_OTHER_METRICS: Final = frozenset(
    {"E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"}
)


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NONE = "NONE"
    UNKNOWN = "UNKNOWN"


SEVERITY_RANK: Final = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.NONE: 4,
    Severity.UNKNOWN: 5,
}


def roundup(value: float) -> float:
    """Smallest one-decimal number >= value, immune to float error (CVSS v3.1 Appendix A)."""
    as_int = round(value * 100_000)
    if as_int % 10_000 == 0:
        return as_int / 100_000.0
    return (math.floor(as_int / 10_000) + 1) / 10.0


def base_score(vector: str) -> float | None:
    """Base score for a CVSS:3.0 or CVSS:3.1 vector, or None if it is not a valid v3 vector."""
    parts = vector.strip().split("/")
    if parts[0] not in {"CVSS:3.0", "CVSS:3.1"}:
        return None
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, sep, value = part.partition(":")
        if not sep or key in metrics or (key not in _BASE_METRICS and key not in _OTHER_METRICS):
            return None
        metrics[key] = value
    try:
        scope = metrics["S"]
        av, ac, ui = _AV[metrics["AV"]], _AC[metrics["AC"]], _UI[metrics["UI"]]
        pr = (_PR_CHANGED if scope == "C" else _PR_UNCHANGED)[metrics["PR"]]
        c, i, a = _CIA[metrics["C"]], _CIA[metrics["I"]], _CIA[metrics["A"]]
    except KeyError:
        return None
    if scope not in _SCOPE:
        return None

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    changed_impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    impact = 6.42 * iss if scope == "U" else changed_impact
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope == "U":
        return roundup(min(impact + exploitability, 10.0))
    return roundup(min(1.08 * (impact + exploitability), 10.0))


def severity_for_score(score: float) -> Severity:
    if score == 0.0:
        return Severity.NONE
    if score < 4.0:
        return Severity.LOW
    if score < 7.0:
        return Severity.MEDIUM
    if score < 9.0:
        return Severity.HIGH
    return Severity.CRITICAL


def severity_from_label(label: object) -> Severity:
    """Map an advisory's own label (GitHub uses MODERATE) onto the CVSS severity bands."""
    if not isinstance(label, str):
        return Severity.UNKNOWN
    normalized = label.strip().upper()
    if normalized == "MODERATE":
        return Severity.MEDIUM
    try:
        return Severity(normalized)
    except ValueError:
        return Severity.UNKNOWN
