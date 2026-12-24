"""CVSS v3.1 base score calculation.

Implements the base-score equations from the FIRST CVSS v3.1 specification, section 7.
GRC uses it to check that the `cvss_score` Red sends matches its `cvss_vector`
("CVSS score must be valid"), and to derive severity. Red does not send severity.
"""

from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def parse_vector(vector: str) -> dict[str, str]:
    """Split 'CVSS:3.1/AV:N/...' into {'AV': 'N', ...}. Assumes the pattern was checked."""
    parts = vector.split("/")
    if parts[0] != "CVSS:3.1":
        raise ValueError("Only CVSS v3.1 vectors are supported")
    metrics = dict(part.split(":", 1) for part in parts[1:])
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if set(metrics) != required:
        raise ValueError("CVSS vector must contain exactly the eight base metrics")
    return metrics


def roundup(value: float) -> float:
    """CVSS v3.1 Roundup (Appendix A): smallest one-decimal number >= value.

    Uses integer arithmetic to avoid floating-point artefacts such as 4.000000001 -> 4.1.
    """
    int_input = round(value * 100_000)
    if int_input % 10_000 == 0:
        return int_input / 100_000.0
    return (math.floor(int_input / 10_000) + 1) / 10.0


def base_score(vector: str) -> float:
    m = parse_vector(vector)
    scope_changed = m["S"] == "C"
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    if scope_changed:
        return roundup(min(1.08 * (impact + exploitability), 10))
    return roundup(min(impact + exploitability, 10))


def severity(score: float) -> str:
    """CVSS v3.1 qualitative severity rating scale."""
    if score == 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"
