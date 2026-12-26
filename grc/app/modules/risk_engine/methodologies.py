"""Pluggable, deterministic risk-assessment methodologies (SRS M10-01).

Each methodology turns the same inputs (a RiskContext) into an Assessment:
likelihood level 1-5, impact level 1-5, score = likelihood x impact (1-25, so scores from
different methodologies stay comparable on the dashboard) and a rating. What differs is
HOW likelihood, impact and rating are derived. Every step is returned in `explanation`, so
the UI and the oral defense can show exactly why a risk got its value.

IMPORTANT: these are models INSPIRED BY ISO/IEC 27005, NIST SP 800-30 Rev.1 and OCTAVE
Allegro. They are not the official formulas of those documents and must not be presented
as such. Assumptions are listed in docs/grc/risk-methodology.md.

No LLM is involved anywhere in this module (SRS A-03).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from app.modules.risk_engine import scoring
from app.modules.risk_engine.cvss import parse_vector

LEVEL_NAMES = {1: "very_low", 2: "low", 3: "moderate", 4: "high", 5: "very_high"}


@dataclass(frozen=True)
class RiskContext:
    """Everything a methodology may use. All values come from the registry or a finding."""

    criticality_tier: int
    cvss_score: float
    cvss_vector: str
    verified: bool = True  # API-03 only accepts verified findings
    asset_type: str = ""
    department: str = ""
    applicable_standards: tuple[str, ...] = ()
    spof_dependents: int = 0  # assets that transitively depend on this one


@dataclass(frozen=True)
class Assessment:
    methodology: str
    likelihood: int
    impact: int
    rating: str
    explanation: dict = field(default_factory=dict)

    @property
    def score(self) -> int:
        return self.likelihood * self.impact

    def as_dict(self) -> dict:
        return {
            "methodology": self.methodology,
            "likelihood": self.likelihood,
            "impact": self.impact,
            "score": self.score,
            "rating": self.rating,
            "explanation": self.explanation,
        }


class Methodology(Protocol):
    id: str
    name: str
    description: str

    def assess(self, ctx: RiskContext) -> Assessment: ...

    def rating(self, likelihood: int, impact: int) -> str: ...


def _clamp(level: int) -> int:
    return max(1, min(5, level))


def _cvss_level(score: float) -> int:
    """CVSS base score -> 1..5 (none / low / medium / high / critical)."""
    if score >= 9.0:
        return 5
    if score >= 7.0:
        return 4
    if score >= 4.0:
        return 3
    if score > 0.0:
        return 2
    return 1


# --------------------------------------------------------------------------- ISO 27005


class Iso27005Inspired:
    """Likelihood x consequence. Unchanged from Phase 1 so stored risks stay reproducible."""

    id = scoring.METHODOLOGY  # "iso27005_inspired_v1"
    weights = {
        "likelihood": "CVSS band 1-5, +1 for network attack vector",
        "impact_by_tier": {t: scoring.impact_for_tier(t) for t in (1, 2, 3, 4)},
    }
    name = "ISO/IEC 27005-inspired (likelihood x consequence)"
    description = (
        "Likelihood from the verified finding's CVSS band (+1 if network-reachable); "
        "consequence from the asset criticality tier. Rating by score thresholds."
    )

    def rating(self, likelihood: int, impact: int) -> str:
        return scoring.rate(likelihood * impact)

    def assess(self, ctx: RiskContext) -> Assessment:
        likelihood = scoring.likelihood_from_cvss(ctx.cvss_score, ctx.cvss_vector)
        impact = scoring.impact_for_tier(ctx.criticality_tier)
        return Assessment(
            methodology=self.id,
            likelihood=likelihood,
            impact=impact,
            rating=self.rating(likelihood, impact),
            explanation={
                "likelihood": f"CVSS {ctx.cvss_score} band, +1 when attack vector is Network",
                "impact": f"criticality tier {ctx.criticality_tier} -> {impact}",
                "rating": "score thresholds 1-4 low, 5-9 medium, 10-16 high, 17-25 critical",
            },
        )


# --------------------------------------------------------------------------- NIST 800-30

# Risk level by (likelihood level, impact level), modeled on the 5x5 qualitative risk
# table in SP 800-30 Rev.1 Appendix I. Rows: likelihood VL..VH; columns: impact VL..VH.
# Verify this table against the authorized SP 800-30 copy indexed in M08.
_NIST_RISK_TABLE: dict[int, tuple[str, ...]] = {
    1: ("very_low", "very_low", "very_low", "low", "low"),
    2: ("very_low", "low", "low", "low", "moderate"),
    3: ("very_low", "low", "moderate", "moderate", "high"),
    4: ("very_low", "low", "moderate", "high", "very_high"),
    5: ("very_low", "low", "moderate", "high", "very_high"),
}
# The register and dashboard use four rating words for every methodology.
_NIST_TO_RATING = {
    "very_low": "low",
    "low": "low",
    "moderate": "medium",
    "high": "high",
    "very_high": "critical",
}
SPOF_IMPACT_UPLIFT_THRESHOLD = 3  # transitive dependents that raise impact one level


class Nist80030Inspired:
    """Overall likelihood combines likelihood of initiation and of adverse impact."""

    id = "nist800_30_inspired_v1"
    weights = {"initiation": 0.5, "adverse_impact": 0.5, "spof_impact_uplift": 1}
    name = "NIST SP 800-30-inspired (threat initiation x adverse impact)"
    description = (
        "Likelihood of initiation from exposure and proof of exploit; likelihood of "
        "adverse impact from CVSS; overall likelihood is their rounded-up mean. Impact "
        "from tier, +1 for single points of failure. Rating from a 5x5 risk table."
    )

    def rating(self, likelihood: int, impact: int) -> str:
        return _NIST_TO_RATING[_NIST_RISK_TABLE[likelihood][impact - 1]]

    def assess(self, ctx: RiskContext) -> Assessment:
        network = parse_vector(ctx.cvss_vector)["AV"] == "N"
        initiation = 5 if (ctx.verified and network) else 4 if ctx.verified else 3
        adverse = _cvss_level(ctx.cvss_score)
        likelihood = _clamp(-(-(initiation + adverse) // 2))  # ceil of the mean
        base_impact = scoring.impact_for_tier(ctx.criticality_tier)
        spof_uplift = 1 if ctx.spof_dependents >= SPOF_IMPACT_UPLIFT_THRESHOLD else 0
        impact = _clamp(base_impact + spof_uplift)
        level = _NIST_RISK_TABLE[likelihood][impact - 1]
        return Assessment(
            methodology=self.id,
            likelihood=likelihood,
            impact=impact,
            rating=_NIST_TO_RATING[level],
            explanation={
                "likelihood_of_initiation": LEVEL_NAMES[initiation],
                "likelihood_of_adverse_impact": LEVEL_NAMES[adverse],
                "overall_likelihood": LEVEL_NAMES[likelihood],
                "impact": f"tier {ctx.criticality_tier} -> {base_impact}"
                + (f", +1 SPOF ({ctx.spof_dependents} dependents)" if spof_uplift else ""),
                "risk_level": level,
            },
        )


# --------------------------------------------------------------------------- OCTAVE

# OCTAVE Allegro ranks impact areas; the rank is the weight. Our default ranking for this
# lab (highest first). Values per area: low=1, moderate=2, high=3.
OCTAVE_AREA_WEIGHTS: dict[str, int] = {
    "reputation": 5,
    "financial": 4,
    "productivity": 3,
    "fines_legal": 2,
    "safety_health": 1,
}
_CUSTOMER_FACING = {"web_application", "rest_api", "llm_chatbot"}
_PRIVACY_LAWS = {"GDPR", "EG-PDPL"}
# Departments whose systems customers see directly (reputation impact is highest).
_EXTERNAL_DEPARTMENTS = {"Sales", "Customer Support", "Digital Services", "Finance"}


class OctaveAllegroInspired:
    """Weighted impact areas -> relative risk score; probability from exploit evidence."""

    id = "octave_allegro_inspired_v1"
    weights = {"impact_areas": OCTAVE_AREA_WEIGHTS}
    name = "OCTAVE Allegro-inspired (weighted impact areas)"
    description = (
        "Impact from five ranked impact areas (reputation, financial, productivity, "
        "fines/legal, safety) scored from asset data; probability high/medium/low from "
        "exploit evidence and CVSS. Rating by score thresholds."
    )

    def rating(self, likelihood: int, impact: int) -> str:
        return scoring.rate(likelihood * impact)

    @staticmethod
    def area_values(ctx: RiskContext) -> dict[str, int]:
        standards = set(ctx.applicable_standards)
        productivity = 3 if ctx.criticality_tier == 1 else 1 if ctx.criticality_tier == 4 else 2
        if ctx.spof_dependents >= SPOF_IMPACT_UPLIFT_THRESHOLD:
            productivity = 3  # an outage spreads to dependent assets
        return {
            "reputation": (
                3
                if ctx.asset_type in _CUSTOMER_FACING and ctx.department in _EXTERNAL_DEPARTMENTS
                else 2
                if ctx.asset_type in _CUSTOMER_FACING
                else 1
            ),
            "financial": 3 if ("PCI-DSS" in standards or ctx.department == "Finance") else 1,
            "productivity": productivity,
            "fines_legal": 3 if standards & _PRIVACY_LAWS else 1,
            # Lab assumption: no operational-technology or safety-of-life systems.
            "safety_health": 1,
        }

    def assess(self, ctx: RiskContext) -> Assessment:
        values = self.area_values(ctx)
        relative = sum(values[a] * w for a, w in OCTAVE_AREA_WEIGHTS.items())  # 15..45
        impact = _clamp(1 + (relative - 15) // 6)  # 15-20->1 ... 39-45->5
        network = parse_vector(ctx.cvss_vector)["AV"] == "N"
        if ctx.verified and network and ctx.cvss_score >= 7.0:
            probability, likelihood = "high", 5
        elif ctx.verified and (network or ctx.cvss_score >= 4.0):
            probability, likelihood = "medium", 3
        else:
            probability, likelihood = "low", 1
        return Assessment(
            methodology=self.id,
            likelihood=likelihood,
            impact=impact,
            rating=self.rating(likelihood, impact),
            explanation={
                "impact_areas": values,
                "area_weights": OCTAVE_AREA_WEIGHTS,
                "relative_risk_score": relative,
                "impact": f"relative score {relative} (range 15-45) -> level {impact}",
                "probability": probability,
            },
        )


# --------------------------------------------------------------------------- CRAMM

_REGULATED = {"PCI-DSS", "GDPR", "EG-PDPL"}


def _regulated(ctx: RiskContext) -> int:
    return 1 if set(ctx.applicable_standards) & _REGULATED else 0


class CrammInspired:
    """Asset value, threat and vulnerability -> measure of risk."""

    id = "cramm_inspired_v1"
    name = "CRAMM-inspired (asset value x threat x vulnerability)"
    description = (
        "Asset value from tier, +1 for regulated data; likelihood from a weighted threat "
        "(attack vector) and vulnerability (CVSS band) level. Rating from the sum."
    )
    weights = {
        "threat": 0.4,
        "vulnerability": 0.6,
        "threat_by_attack_vector": {"N": 5, "A": 4, "L": 3, "P": 2},
        "regulated_data_value_uplift": 1,
    }

    def rating(self, likelihood: int, impact: int) -> str:
        total = likelihood + impact
        return (
            "critical" if total >= 9 else "high" if total >= 7
            else "medium" if total >= 5 else "low"
        )

    def assess(self, ctx: RiskContext) -> Assessment:
        vector = parse_vector(ctx.cvss_vector)["AV"]
        threat = self.weights["threat_by_attack_vector"][vector]
        vulnerability = _cvss_level(ctx.cvss_score)
        likelihood = _clamp(int(0.4 * threat + 0.6 * vulnerability + 0.5))
        impact = _clamp(scoring.impact_for_tier(ctx.criticality_tier) + _regulated(ctx))
        return Assessment(
            methodology=self.id,
            likelihood=likelihood,
            impact=impact,
            rating=self.rating(likelihood, impact),
            explanation={
                "threat": threat,
                "vulnerability": vulnerability,
                "asset_value": impact,
                "weights": self.weights,
            },
        )


# --------------------------------------------------------------------------- MEHARI


class MehariInspired:
    """Seriousness from intrinsic impact and potentiality (ease of exploitation)."""

    id = "mehari_inspired_v1"
    name = "MEHARI-inspired (potentiality x intrinsic impact)"
    description = (
        "Potentiality starts at 1 and gains a point for each exposure factor; intrinsic "
        "impact comes from the tier. Maximum-impact scenarios are never rated below high."
    )
    weights = {"network": 1, "low_complexity": 1, "no_privileges": 1, "cvss_7_or_more": 1}

    def rating(self, likelihood: int, impact: int) -> str:
        if impact >= 4 and likelihood >= 4:
            return "critical"
        if impact == 5 and likelihood >= 2:
            return "high"
        return scoring.rate(likelihood * impact)

    def assess(self, ctx: RiskContext) -> Assessment:
        v = parse_vector(ctx.cvss_vector)
        factors = {
            "network": v["AV"] == "N",
            "low_complexity": v["AC"] == "L",
            "no_privileges": v["PR"] == "N",
            "cvss_7_or_more": ctx.cvss_score >= 7.0,
        }
        likelihood = _clamp(1 + sum(self.weights[k] for k, hit in factors.items() if hit))
        impact = scoring.impact_for_tier(ctx.criticality_tier)
        return Assessment(
            methodology=self.id,
            likelihood=likelihood,
            impact=impact,
            rating=self.rating(likelihood, impact),
            explanation={"exposure_factors": factors, "weights": self.weights},
        )


# --------------------------------------------------------------------------- EBIOS


class EbiosInspired:
    """Gravity of the feared event and likelihood of the operational scenario."""

    id = "ebios_rm_inspired_v1"
    name = "EBIOS RM-inspired (gravity x scenario likelihood, 4x4)"
    description = (
        "Both scales are 1-4. Likelihood from how easy the scenario is; gravity from the "
        "tier, +1 for regulated data. Rating: acceptable, tolerable or unacceptable bands."
    )
    weights = {"network": 1, "low_complexity": 1, "no_privileges_or_user_action": 1}

    def rating(self, likelihood: int, impact: int) -> str:
        total = likelihood + impact
        return (
            "critical" if total >= 8 else "high" if total >= 6
            else "medium" if total >= 4 else "low"
        )

    def assess(self, ctx: RiskContext) -> Assessment:
        v = parse_vector(ctx.cvss_vector)
        factors = {
            "network": v["AV"] == "N",
            "low_complexity": v["AC"] == "L",
            "no_privileges_or_user_action": v["PR"] == "N" and v["UI"] == "N",
        }
        likelihood = min(4, 1 + sum(self.weights[k] for k, hit in factors.items() if hit))
        base = {1: 4, 2: 3, 3: 2, 4: 1}[ctx.criticality_tier]
        impact = min(4, base + _regulated(ctx))
        return Assessment(
            methodology=self.id,
            likelihood=likelihood,
            impact=impact,
            rating=self.rating(likelihood, impact),
            explanation={"scenario_factors": factors, "gravity": impact, "weights": self.weights},
        )


REGISTRY: dict[str, Methodology] = {
    m.id: m
    for m in (
        Iso27005Inspired(),
        Nist80030Inspired(),
        OctaveAllegroInspired(),
        CrammInspired(),
        MehariInspired(),
        EbiosInspired(),
    )
}
DEFAULT_METHODOLOGY = Iso27005Inspired.id


def get(methodology_id: str) -> Methodology:
    try:
        return REGISTRY[methodology_id]
    except KeyError as exc:
        raise ValueError(
            f"Unknown risk methodology '{methodology_id}'. Known: {sorted(REGISTRY)}"
        ) from exc


def compare(ctx: RiskContext) -> list[dict]:
    return [m.assess(ctx).as_dict() for m in REGISTRY.values()]
