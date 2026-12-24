"""Rule-based SLA scanner (SRS M12-03).

Reads the uploaded SLA page by page and flags what a reviewer should look at: uptime
guarantees, recovery commitments, penalties, vague wording, broad exclusions and missing
commitments. Every flag quotes the original line and page.

It does NOT make legal conclusions. Vague or one-sided clauses are flagged for human legal
review. No LLM is used, so nothing can be invented; the scan is deterministic.
"""

from __future__ import annotations

import re

MINUTES_PER_MONTH = 30 * 24 * 60
UNIT_MINUTES = {"minute": 1, "min": 1, "hour": 60, "hr": 60, "day": 1440, "business day": 1440}

_UPTIME = re.compile(r"(\d{2,3}(?:\.\d{1,4})?)\s?%", re.IGNORECASE)
_UPTIME_WORDS = re.compile(r"\b(uptime|availability|available|availabile)\b", re.IGNORECASE)
_PERIOD = re.compile(
    r"\b(monthly|per month|calendar month|quarterly|per quarter|annual|"
    r"annually|per year|yearly)\b",
    re.IGNORECASE,
)
_DURATION = re.compile(
    r"(\d+(?:\.\d+)?)\s*(business days?|minutes?|mins?|hours?|hrs?|days?)\b", re.IGNORECASE
)
_RECOVERY_WORDS = re.compile(
    r"\b(restor\w*|recover\w*|RTO|resolution|resolve\w*|"
    r"reinstat\w*)\b",
    re.IGNORECASE,
)
_RPO_WORDS = re.compile(
    r"\b(RPO|recovery point|data loss|backup frequency|backed up)\b", re.IGNORECASE
)
_PENALTY = re.compile(
    r"\b(service credits?|penalt\w*|liquidated damages|refund|credit of)\b", re.IGNORECASE
)
_CAP = re.compile(
    r"\b(maximum|max\.?|cap(?:ped)?|not exceed|up to)\b\D{0,40}(\d{1,3})\s?%", re.IGNORECASE
)
_SOLE_REMEDY = re.compile(r"\bsole (and exclusive )?remedy\b", re.IGNORECASE)
VAGUE_PHRASES = (
    r"commercially reasonable",
    r"best efforts?",
    r"reasonable efforts?",
    r"reasonable endeavou?rs",
    r"where (possible|practicable|feasible)",
    r"as soon as (reasonably )?(possible|practicable)",
    r"endeavou?r to",
    r"aims? to",
    r"targets?\b",
    r"at its (sole )?discretion",
    r"from time to time",
    r"substantially",
    r"generally available",
    r"use (all )?reasonable",
)
_VAGUE = re.compile(r"\b(" + "|".join(VAGUE_PHRASES) + r")", re.IGNORECASE)
_EXCLUSION = re.compile(
    r"\b(scheduled maintenance|planned maintenance|emergency maintenance|"
    r"force majeure|excluded from (the )?(uptime|availability)|"
    r"does not include|shall not count)\b",
    re.IGNORECASE,
)


def _minutes(value: str, unit: str) -> float:
    unit = unit.lower().rstrip("s")
    unit = {"min": "minute", "hr": "hour"}.get(unit, unit)
    return float(value) * UNIT_MINUTES.get(unit, UNIT_MINUTES.get(unit.split()[0], 1))


def _excerpt(line: str) -> str:
    line = " ".join(line.split())
    return line if len(line) <= 300 else line[:297] + "..."


def scan(pages: list[tuple[int, str]], bia: dict | None = None) -> dict:
    """pages: (page_number, text). bia: optional {rto_minutes, rpo_minutes, mtd_minutes}."""
    flags: list[dict] = []
    uptime, recovery, rpo_terms, penalties = [], [], [], []

    def flag(
        category: str,
        severity: str,
        page: int | None,
        line: str | None,
        message: str,
        legal_review: bool = False,
    ) -> None:
        flags.append(
            {
                "category": category,
                "severity": severity,
                "page": page,
                "excerpt": _excerpt(line) if line else None,
                "message": message,
                "requires_legal_review": legal_review,
            }
        )

    for page, text in pages:
        for line in text.split("\n"):
            if not line.strip():
                continue
            if _UPTIME_WORDS.search(line):
                for match in _UPTIME.finditer(line):
                    pct = float(match.group(1))
                    if 50 <= pct <= 100:
                        period = _PERIOD.search(line)
                        allowed = round((100 - pct) / 100 * MINUTES_PER_MONTH, 1)
                        uptime.append(
                            {
                                "percent": pct,
                                "page": page,
                                "period": period.group(1).lower() if period else None,
                                "allowed_downtime_minutes_per_30_days": allowed,
                                "excerpt": _excerpt(line),
                            }
                        )
                        flag(
                            "uptime",
                            "info",
                            page,
                            line,
                            f"Uptime commitment {pct}% allows about {allowed} minutes of "
                            "downtime per 30 days.",
                        )
                        if not period:
                            flag(
                                "uptime",
                                "review",
                                page,
                                line,
                                "No measurement period stated for the uptime figure.",
                                legal_review=True,
                            )
            if _RECOVERY_WORDS.search(line) or _RPO_WORDS.search(line):
                for value, unit in _DURATION.findall(line):
                    entry = {
                        "minutes": _minutes(value, unit),
                        "text": f"{value} {unit}",
                        "page": page,
                        "excerpt": _excerpt(line),
                    }
                    if _RPO_WORDS.search(line):
                        rpo_terms.append(entry)
                        flag(
                            "recovery_point",
                            "info",
                            page,
                            line,
                            f"Data-loss / backup commitment: {value} {unit}.",
                        )
                    else:
                        recovery.append(entry)
                        flag(
                            "recovery_time",
                            "info",
                            page,
                            line,
                            f"Recovery commitment: {value} {unit}.",
                        )
            if _PENALTY.search(line):
                cap = _CAP.search(line)
                penalties.append(
                    {
                        "page": page,
                        "excerpt": _excerpt(line),
                        "cap_percent": int(cap.group(2)) if cap else None,
                    }
                )
                flag(
                    "penalty",
                    "info",
                    page,
                    line,
                    "Penalty / service-credit clause"
                    + (f" (capped at {cap.group(2)}%)." if cap else "."),
                )
            if _SOLE_REMEDY.search(line):
                flag(
                    "weakness",
                    "review",
                    page,
                    line,
                    "Service credits are the sole remedy: "
                    "this may limit other claims after a long outage.",
                    legal_review=True,
                )
            for match in _VAGUE.finditer(line):
                flag(
                    "vague_language",
                    "review",
                    page,
                    line,
                    f'Vague commitment wording: "{match.group(1)}". Check whether this is an '
                    "enforceable obligation.",
                    legal_review=True,
                )
            if _EXCLUSION.search(line):
                flag(
                    "exclusion",
                    "review",
                    page,
                    line,
                    "Exclusion from the availability "
                    "commitment; check how broad it is and whether it is capped.",
                    legal_review=True,
                )

    if not uptime:
        flag(
            "missing_commitment",
            "warning",
            None,
            None,
            "No uptime/availability percentage was found.",
        )
    if not recovery:
        flag(
            "missing_commitment",
            "warning",
            None,
            None,
            "No recovery-time commitment (restore/RTO/resolution time) was found.",
        )
    if not rpo_terms:
        flag(
            "missing_commitment",
            "warning",
            None,
            None,
            "No recovery-point (data loss / backup frequency) commitment was found.",
        )
    if not penalties:
        flag(
            "missing_commitment",
            "warning",
            None,
            None,
            "No penalty or service-credit clause was found.",
        )

    if bia:
        for entry in recovery:
            if entry["minutes"] > bia["rto_minutes"]:
                flag(
                    "bia_gap",
                    "warning",
                    entry["page"],
                    entry["excerpt"],
                    f"Vendor recovery commitment {entry['text']} exceeds the BIA RTO of "
                    f"{bia['rto_minutes']} min.",
                )
        for entry in rpo_terms:
            if entry["minutes"] > bia["rpo_minutes"]:
                flag(
                    "bia_gap",
                    "warning",
                    entry["page"],
                    entry["excerpt"],
                    f"Vendor data-loss commitment {entry['text']} exceeds the BIA RPO of "
                    f"{bia['rpo_minutes']} min.",
                )
        for entry in uptime:
            if entry["allowed_downtime_minutes_per_30_days"] > bia["mtd_minutes"]:
                flag(
                    "bia_gap",
                    "warning",
                    entry["page"],
                    entry["excerpt"],
                    f"The SLA allows {entry['allowed_downtime_minutes_per_30_days']} min of "
                    f"downtime per 30 days, more than the BIA MTD of {bia['mtd_minutes']} min.",
                )

    return {
        "uptime_commitments": uptime,
        "recovery_commitments": recovery,
        "recovery_point_commitments": rpo_terms,
        "penalty_clauses": penalties,
        "flags": flags,
        "summary": {
            "flags": len(flags),
            "requires_legal_review": sum(f["requires_legal_review"] for f in flags),
            "warnings": sum(f["severity"] == "warning" for f in flags),
        },
        "method": "deterministic keyword scan",
        "disclaimer": "Automated scan to guide review. It is not legal advice; flagged clauses "
        "need review by a qualified person.",
    }
