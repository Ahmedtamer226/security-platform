"""BIA validation, impact classification and disaster-recovery site recommendation.

Pure functions (no database) so the maths can be tested and defended on its own.

Invariant (SRS M12-01, hard rule): RTO + WRT <= MTD.
RPO is about data loss, not downtime, so it is validated on its own and is never part of
that sum.
"""

from __future__ import annotations

from dataclasses import dataclass

IMPACT_AREAS = ("financial", "operational", "legal_regulatory", "reputational", "safety")
CLASS_BY_MAX = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "low"}
MAX_MINUTES = 60 * 24 * 365  # one year


def bia_errors(mtd: int, rto: int, wrt: int, rpo: int) -> list[tuple[str, str]]:
    """(json_pointer, message) for every rule broken. Empty list = valid."""
    errors: list[tuple[str, str]] = []
    for name, value, minimum in (
        ("mtd_minutes", mtd, 1),
        ("rto_minutes", rto, 1),
        ("wrt_minutes", wrt, 0),
        ("rpo_minutes", rpo, 0),
    ):
        if not isinstance(value, int) or isinstance(value, bool):
            errors.append((f"/{name}", "must be a whole number of minutes"))
        elif not minimum <= value <= MAX_MINUTES:
            errors.append((f"/{name}", f"must be between {minimum} and {MAX_MINUTES} minutes"))
    if errors:
        return errors
    if rto + wrt > mtd:
        errors.append(
            ("/rto_minutes", f"RTO + WRT must not exceed MTD: {rto} + {wrt} = {rto + wrt} > {mtd}")
        )
    return errors


def impact_class(ratings: dict[str, int]) -> str:
    """The worst area decides: a process that could cause critical legal harm is critical
    even if its financial impact is low."""
    missing = [a for a in IMPACT_AREAS if a not in ratings]
    if missing:
        raise ValueError(f"missing impact ratings: {missing}")
    for area in IMPACT_AREAS:
        if not 1 <= ratings[area] <= 5:
            raise ValueError(f"{area} must be 1-5")
    return CLASS_BY_MAX[max(ratings[a] for a in IMPACT_AREAS)]


def asset_warnings(mtd: int, rpo: int, assets: list[dict]) -> list[str]:
    """Differences from the asset registry: warnings for a human, not errors."""
    warnings = []
    for asset in assets:
        if mtd > asset["mtd_minutes"]:
            warnings.append(
                f"{asset['hostname']}: BIA MTD {mtd} min is longer than the asset "
                f"registry MTD {asset['mtd_minutes']} min"
            )
        if rpo > asset["rpo_minutes"]:
            warnings.append(
                f"{asset['hostname']}: BIA RPO {rpo} min is looser than the asset "
                f"registry RPO {asset['rpo_minutes']} min"
            )
    return warnings


# ------------------------------------------------------------------ DR sites
@dataclass(frozen=True)
class Site:
    site_type: str
    cost_category: str
    cost_rank: int
    best_rto_minutes: int  # fastest recovery the site type can normally support
    best_rpo_minutes: int  # smallest data loss it can normally support
    description: str
    trade_offs: str


# Planning assumptions (typical industry ranges, not vendor quotes or guarantees).
# They are deliberately round numbers; adjust them to the organisation's real contracts.
SITES = (
    Site(
        "cold",
        "low",
        1,
        3 * 24 * 60,
        24 * 60,
        "Space, power and connectivity only; hardware and data are brought in after the disaster.",
        "Cheapest, but recovery takes days and depends on restoring from backups.",
    ),
    Site(
        "warm",
        "medium",
        2,
        12 * 60,
        4 * 60,
        "Pre-installed hardware and network; data restored from recent backups or "
        "periodic replication.",
        "Balanced cost; recovery in hours to a day; some data loss since the last copy.",
    ),
    Site(
        "hot",
        "high",
        3,
        60,
        15,
        "Fully equipped and continuously synchronised; staff switch over in under a few hours.",
        "Fast recovery and little data loss, but you pay for a second live environment.",
    ),
    Site(
        "mirrored",
        "very_high",
        4,
        0,
        0,
        "Active-active copy running in real time; failover is near-instant with no data loss.",
        "Highest cost and operational complexity; needed only for zero-downtime services.",
    ),
)
BUDGET_RANK = {"low": 1, "medium": 2, "high": 3, "very_high": 4}


def _fit(site: Site, rto: int, rpo: int) -> list[str]:
    problems = []
    if site.best_rto_minutes > rto:
        problems.append(
            f"cannot normally recover within the RTO of {rto} min "
            f"(typical best {site.best_rto_minutes} min)"
        )
    if site.best_rpo_minutes > rpo:
        problems.append(
            f"cannot normally keep data loss within the RPO of {rpo} min "
            f"(typical best {site.best_rpo_minutes} min)"
        )
    return problems


def recommend_site(
    rto: int, rpo: int, mtd: int, impact: str, best_tier: int | None, budget: str
) -> dict:
    """Cheapest site type that meets RTO and RPO, raised for business criticality."""
    if budget not in BUDGET_RANK:
        raise ValueError(f"budget must be one of {list(BUDGET_RANK)}")
    reasons = []
    floor_rank = 1
    if best_tier == 1 or impact == "critical":
        floor_rank = 3
        reasons.append("Tier 1 asset or critical impact: at least a hot site is required.")
    elif best_tier == 2 or impact == "high":
        floor_rank = 2
        reasons.append("Tier 2 asset or high impact: at least a warm site is required.")

    evaluated = []
    for site in SITES:
        problems = _fit(site, rto, rpo)
        if site.cost_rank < floor_rank:
            problems.append("below the minimum site class for this business criticality")
        evaluated.append(
            {
                "site_type": site.site_type,
                "cost_category": site.cost_category,
                "suitability": "meets requirements" if not problems else "does not meet",
                "problems": problems,
                "within_budget": site.cost_rank <= BUDGET_RANK[budget],
                "description": site.description,
                "trade_offs": site.trade_offs,
            }
        )
    suitable = [e for e, s in zip(evaluated, SITES, strict=True) if not e["problems"]]
    recommended = suitable[0] if suitable else evaluated[-1]
    reasons.insert(
        0,
        f"RTO {rto} min and RPO {rpo} min (MTD {mtd} min): the "
        f"{recommended['site_type']} site is the least expensive type that "
        "normally meets both.",
    )
    budget_gap = not recommended["within_budget"]
    affordable = [e for e in evaluated if e["within_budget"]]
    best_affordable = affordable[-1] if affordable else None
    if budget_gap:
        reasons.append(
            f"The {budget} budget does not cover a {recommended['site_type']} site. The best "
            f"affordable option, {best_affordable['site_type']}, "
            f"{'; '.join(best_affordable['problems']) or 'meets the requirements'}. Either "
            "raise the budget or relax the recovery objectives with the process owner."
        )
    return {
        "recommended_site": recommended["site_type"],
        "cost_category": recommended["cost_category"],
        "expected_suitability": recommended["suitability"],
        "reasons": reasons,
        "budget": budget,
        "budget_gap": budget_gap,
        "best_affordable_site": best_affordable["site_type"] if best_affordable else None,
        "options": evaluated,
        "basis": "Typical capability ranges per site type (planning assumptions, not vendor "
        "costs or recovery guarantees).",
    }
