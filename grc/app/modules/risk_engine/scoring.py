"""Deterministic risk scoring (Phase 1 model).

Methodology id: `iso27005_inspired_v1`. This is a simple, documented model INSPIRED BY
the ISO/IEC 27005 likelihood x consequence approach. It is not an official ISO or NIST
formula. Phase 2 puts this behind a pluggable interface next to NIST SP 800-30 and
OCTAVE-inspired methods. See docs/grc/risk-methodology.md.

    risk_score = likelihood (1-5) x impact (1-5)        -> 1..25

Impact comes from the asset's criticality tier (the registry is the single source of
truth for criticality). Likelihood comes from the CVSS base score of a VERIFIED finding,
plus one level when the attack vector is Network (reachable remotely), capped at 5.

The LLM never touches these numbers (SRS A-03).
"""

from __future__ import annotations

from dataclasses import dataclass

from app.modules.risk_engine.cvss import parse_vector

METHODOLOGY = "iso27005_inspired_v1"

# Tier 1 = critical asset -> highest consequence.
IMPACT_BY_TIER: dict[int, int] = {1: 5, 2: 4, 3: 3, 4: 2}

# Rating thresholds on the 1..25 scale.
RATING_THRESHOLDS: list[tuple[int, str]] = [(17, "critical"), (10, "high"), (5, "medium")]

# How many likelihood levels an EXECUTED containment removes. These are assumptions
# documented in the methodology, not measured control effectiveness.
CONTAINMENT_LIKELIHOOD_REDUCTION: dict[str, int] = {
    "virtual_patch": 2,
    "isolate_host": 2,
    "block_ip": 1,
    "disable_user": 1,
    "none": 0,
}
# Extra reduction when Blue's PoC retest proves the fix (result patched, control passed).
PATCHED_RETEST_BONUS = 1


@dataclass(frozen=True)
class RiskScore:
    likelihood: int
    impact: int

    @property
    def score(self) -> int:
        return self.likelihood * self.impact

    @property
    def rating(self) -> str:
        return rate(self.score)


def rate(score: int) -> str:
    for threshold, label in RATING_THRESHOLDS:
        if score >= threshold:
            return label
    return "low"


def impact_for_tier(tier: int) -> int:
    if tier not in IMPACT_BY_TIER:
        raise ValueError(f"criticality_tier must be 1-4, got {tier}")
    return IMPACT_BY_TIER[tier]


def likelihood_from_cvss(cvss_score: float, cvss_vector: str) -> int:
    if cvss_score >= 9.0:
        level = 5
    elif cvss_score >= 7.0:
        level = 4
    elif cvss_score >= 4.0:
        level = 3
    elif cvss_score > 0.0:
        level = 2
    else:
        level = 1
    if parse_vector(cvss_vector)["AV"] == "N":
        level += 1
    return min(level, 5)


def inherent_from_finding(tier: int, cvss_score: float, cvss_vector: str) -> RiskScore:
    return RiskScore(
        likelihood=likelihood_from_cvss(cvss_score, cvss_vector),
        impact=impact_for_tier(tier),
    )


def residual_after_containment(
    current: RiskScore, containment_action: str, patched_retest: bool
) -> RiskScore:
    """Residual risk after an executed containment. Likelihood never drops below 1."""
    if containment_action not in CONTAINMENT_LIKELIHOOD_REDUCTION:
        raise ValueError(f"Unknown containment_action: {containment_action}")
    reduction = CONTAINMENT_LIKELIHOOD_REDUCTION[containment_action]
    if patched_retest:
        reduction += PATCHED_RETEST_BONUS
    return RiskScore(likelihood=max(1, current.likelihood - reduction), impact=current.impact)
