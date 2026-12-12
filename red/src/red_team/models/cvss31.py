"""CVSS v3.1 base score and qualitative severity (Red-internal; ADR-004 D4, D6).

Implements the base equations of the FIRST CVSS v3.1 Specification (section 7.1),
the metric weights of section 7.4, the ``Roundup`` function of Appendix A and the
qualitative severity scale of section 5:
https://www.first.org/cvss/v3.1/specification-document

All arithmetic uses :class:`decimal.Decimal`, so no binary-float error can reach the
rounding step. ``Roundup`` still follows Appendix A exactly (round to 5 decimal places
first, then round up to one decimal), which gives the same results as FIRST's own
calculator (``cvsscalc31.js``); the unit tests compare the two over every base vector.

Only the standard library is used. This module computes; it never decides whether a
vulnerability exists (SRS A-03).
"""

from __future__ import annotations

import re
from decimal import ROUND_HALF_UP, Decimal, localcontext
from enum import StrEnum

from red_team.models.common import CVSS31_VECTOR_PATTERN

_VECTOR_RE = re.compile(CVSS31_VECTOR_PATTERN)
_ONE_DECIMAL = Decimal("0.1")
_TEN = Decimal("10")

# ---- section 7.4 metric weights (identical to FIRST's cvsscalc31.js) ----------

_AV = {"N": Decimal("0.85"), "A": Decimal("0.62"), "L": Decimal("0.55"), "P": Decimal("0.2")}
_AC = {"L": Decimal("0.77"), "H": Decimal("0.44")}
_PR = {
    "U": {"N": Decimal("0.85"), "L": Decimal("0.62"), "H": Decimal("0.27")},  # Scope Unchanged
    "C": {"N": Decimal("0.85"), "L": Decimal("0.68"), "H": Decimal("0.5")},  # Scope Changed
}
_UI = {"N": Decimal("0.85"), "R": Decimal("0.62")}
_CIA = {"H": Decimal("0.56"), "L": Decimal("0.22"), "N": Decimal("0")}

_EXPLOITABILITY_COEFFICIENT = Decimal("8.22")
_SCOPE_COEFFICIENT = Decimal("1.08")


class Severity(StrEnum):
    """Section 5 qualitative severity rating."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def parse_vector(vector: str) -> dict[str, str]:
    """Split a CVSS v3.1 base vector into ``{metric: value}``.

    Only the complete base vector in the specification's order is accepted
    (``CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_``), the same pattern the shared
    contracts use. Temporal or environmental metrics, other versions, lower case,
    whitespace and a trailing newline are rejected.
    """
    if not isinstance(vector, str):
        raise TypeError("CVSS vector must be a string")
    if not _VECTOR_RE.fullmatch(vector):
        raise ValueError("not a complete CVSS v3.1 base vector")
    return dict(part.split(":", 1) for part in vector.split("/")[1:])


def roundup(value: Decimal) -> Decimal:
    """Appendix A ``Roundup``: the smallest one-decimal number >= ``value``.

    ``value`` is first rounded to the nearest integer after multiplying by 100,000
    (half up, as ``Math.round`` does in FIRST's calculator), so differences beyond
    the fifth decimal place are ignored. Returns a Decimal with exactly one decimal.
    """
    int_input = int((value * 100000).to_integral_value(rounding=ROUND_HALF_UP))
    if int_input % 10000 == 0:
        return (Decimal(int_input) / 100000).quantize(_ONE_DECIMAL)
    return (Decimal(int_input // 10000 + 1) / 10).quantize(_ONE_DECIMAL)


def base_score(vector: str) -> Decimal:
    """Section 7.1 base score of a CVSS v3.1 vector, as a one-decimal Decimal."""
    m = parse_vector(vector)
    scope = m["S"]
    with localcontext() as ctx:
        ctx.prec = 60  # (ISS - 0.02)**15 needs more than the default 28 digits
        iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
        if scope == "U":
            impact = Decimal("6.42") * iss
        else:
            impact = (
                Decimal("7.52") * (iss - Decimal("0.029"))
                - Decimal("3.25") * (iss - Decimal("0.02")) ** 15
            )
        exploitability = (
            _EXPLOITABILITY_COEFFICIENT
            * _AV[m["AV"]]
            * _AC[m["AC"]]
            * _PR[scope][m["PR"]]
            * _UI[m["UI"]]
        )
        if impact <= 0:
            return Decimal("0.0")
        total = impact + exploitability
        if scope == "C":
            total = _SCOPE_COEFFICIENT * total
        return roundup(min(total, _TEN))


def _as_score(score: Decimal | float | int) -> Decimal:
    if isinstance(score, bool) or not isinstance(score, Decimal | float | int):
        raise TypeError("score must be a number")
    value = score if isinstance(score, Decimal) else Decimal(str(score))
    if not value.is_finite() or value < 0 or value > _TEN:
        raise ValueError("score must be between 0.0 and 10.0")
    if value != value.quantize(_ONE_DECIMAL):
        raise ValueError("score must have at most one decimal place")
    return value


def severity(score: Decimal | float | int) -> Severity:
    """Section 5 rating of a base score (0.0-10.0, at most one decimal place)."""
    value = _as_score(score)
    if value == 0:
        return Severity.NONE
    if value < 4:
        return Severity.LOW
    if value < 7:
        return Severity.MEDIUM
    if value < 9:
        return Severity.HIGH
    return Severity.CRITICAL


def score_matches(vector: str, score: Decimal | float | int) -> bool:
    """ADR-004 D4: does ``score`` equal the base score computed from ``vector``?

    Compared at one decimal place with decimal arithmetic (``Decimal(str(score))``),
    never by float equality. Malformed vectors or scores raise.
    """
    return _as_score(score) == base_score(vector)
