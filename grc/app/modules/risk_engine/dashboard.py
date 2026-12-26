"""Read models for the executive risk dashboard, the STRIDE view and SPOF analysis.

Everything here is computed from stored rows on each request (the registry holds tens of
assets and hundreds of risks at most), so the numbers are always consistent with the
risk register and its history. Ratings are counted from the stored rating of each risk,
which the risk's own methodology assigned.
"""

from __future__ import annotations

from collections import Counter, defaultdict

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.finding import Finding
from app.models.incident import Incident
from app.models.risk import RiskEvent, RiskItem
from app.modules.risk_engine import spof
from app.modules.risk_engine.service import dependency_nodes
from app.schemas.common import format_utc

RATINGS = ("critical", "high", "medium", "low")
STRIDE = (
    "spoofing",
    "tampering",
    "repudiation",
    "information_disclosure",
    "denial_of_service",
    "elevation_of_privilege",
)


def _distribution(values: list[str]) -> dict[str, int]:
    counts = Counter(values)
    return {rating: counts.get(rating, 0) for rating in RATINGS}


def exposure_trend(db: Session, limit: int = 200) -> list[dict]:
    """Running totals after every risk change, oldest first (last `limit` points).

    A finding adds its inherent score to both totals (residual starts equal to inherent);
    a containment changes only the residual total by (after - before).
    """
    inherent_total = residual_total = 0
    points: list[dict] = []
    events = db.scalars(select(RiskEvent).order_by(RiskEvent.created_at, RiskEvent.event_id))
    for event in events:
        if event.source_type == "finding":
            inherent_total += event.inherent_after
            residual_total += event.residual_after
        else:
            residual_total += event.residual_after - (event.residual_before or 0)
        points.append(
            {
                "timestamp": format_utc(event.created_at, micro=True),
                "source_type": event.source_type.split(".")[0],
                "source_id": event.source_id,
                "inherent_total": inherent_total,
                "residual_total": residual_total,
            }
        )
    return points[-limit:]


def risk_dashboard(db: Session, latest: int = 5) -> dict:
    assets = {a.asset_id: a for a in db.scalars(select(Asset).where(Asset.status == "active"))}
    open_risks = list(db.scalars(select(RiskItem).where(RiskItem.status == "open")))

    by_department: dict[str, dict] = defaultdict(
        lambda: {"risk_count": 0, "inherent_total": 0, "residual_total": 0}
    )
    by_asset: dict[str, dict] = {}
    by_framework: dict[str, dict] = defaultdict(lambda: {"risk_count": 0, "residual_total": 0})
    stride_counts: Counter[str] = Counter()
    for risk in open_risks:
        asset = assets.get(risk.asset_id)
        department = asset.department if asset else "unknown"
        dept = by_department[department]
        dept["risk_count"] += 1
        dept["inherent_total"] += risk.inherent_score
        dept["residual_total"] += risk.residual_score
        entry = by_asset.setdefault(
            risk.asset_id,
            {
                "asset_id": risk.asset_id,
                "hostname": asset.hostname if asset else None,
                "criticality_tier": asset.criticality_tier if asset else None,
                "risk_count": 0,
                "inherent_total": 0,
                "residual_total": 0,
                "max_residual": 0,
            },
        )
        entry["risk_count"] += 1
        entry["inherent_total"] += risk.inherent_score
        entry["residual_total"] += risk.residual_score
        entry["max_residual"] = max(entry["max_residual"], risk.residual_score)
        for standard in (asset.applicable_standards if asset else []) or []:
            by_framework[standard]["risk_count"] += 1
            by_framework[standard]["residual_total"] += risk.residual_score
        stride_counts.update(risk.stride or [])

    residual_counts = _distribution([r.residual_rating for r in open_risks])
    open_findings = db.scalar(
        select(func.count()).select_from(Finding).where(Finding.status == "open")
    )
    critical_findings = db.scalar(
        select(func.count())
        .select_from(Finding)
        .where(Finding.status == "open", Finding.severity == "critical")
    )
    latest_findings = db.scalars(select(Finding).order_by(Finding.received_at.desc()).limit(latest))
    latest_incidents = db.scalars(
        select(Incident).order_by(Incident.updated_at.desc()).limit(latest)
    )
    containments = db.scalars(
        select(RiskEvent)
        .where(RiskEvent.source_type.startswith("incident"))
        .order_by(RiskEvent.created_at.desc())
        .limit(latest)
    )

    def hostname(asset_id: str) -> str | None:
        return assets[asset_id].hostname if asset_id in assets else None

    return {
        "summary": {
            "total_assets": len(assets),
            "tier1_assets": sum(1 for a in assets.values() if a.criticality_tier == 1),
            "open_findings": int(open_findings or 0),
            "critical_findings": int(critical_findings or 0),
            "total_risks": len(open_risks),
            "critical_risks": residual_counts["critical"],
            "high_risks": residual_counts["high"],
            "medium_risks": residual_counts["medium"],
            "low_risks": residual_counts["low"],
            "inherent_total": sum(r.inherent_score for r in open_risks),
            "residual_total": sum(r.residual_score for r in open_risks),
        },
        "inherent_distribution": _distribution([r.inherent_rating for r in open_risks]),
        "residual_distribution": residual_counts,
        "risk_by_department": [
            {"department": d, **v}
            for d, v in sorted(by_department.items(), key=lambda kv: -kv[1]["residual_total"])
        ],
        "risk_by_asset": sorted(by_asset.values(), key=lambda v: -v["residual_total"]),
        "risk_by_framework": [
            {"framework": f, **v}
            for f, v in sorted(by_framework.items(), key=lambda kv: -kv[1]["residual_total"])
        ],
        "stride": {category: stride_counts.get(category, 0) for category in STRIDE},
        "trend": exposure_trend(db),
        "latest_findings": [
            {
                "finding_id": f.finding_id,
                "asset_id": f.asset_id,
                "hostname": hostname(f.asset_id),
                "title": f.title,
                "severity": f.severity,
                "cvss_score": f.cvss_score,
                "received_at": format_utc(f.received_at, micro=True),
            }
            for f in latest_findings
        ],
        "latest_incidents": [
            {
                "incident_id": i.incident_id,
                "asset_id": i.asset_id,
                "hostname": hostname(i.asset_id),
                "revision": i.revision,
                "containment_action": i.containment_action,
                "containment_status": i.containment_status,
                "updated_at": format_utc(i.updated_at, micro=True),
            }
            for i in latest_incidents
        ],
        "recent_containments": [
            {
                "incident_id": e.source_id,
                "risk_id": e.risk_id,
                "asset_id": e.asset_id,
                "hostname": hostname(e.asset_id),
                "residual_before": e.residual_before,
                "residual_after": e.residual_after,
                "at": format_utc(e.created_at, micro=True),
            }
            for e in containments
        ],
    }


def stride_view(db: Session, asset_id: str | None = None) -> list[dict]:
    """Open risks per asset per STRIDE category, with the highest residual in each."""
    stmt = select(RiskItem).where(RiskItem.status == "open")
    if asset_id:
        stmt = stmt.where(RiskItem.asset_id == asset_id)
    assets = {a.asset_id: a for a in db.scalars(select(Asset))}
    matrix: dict[str, dict] = {}
    for risk in db.scalars(stmt):
        asset = assets.get(risk.asset_id)
        row = matrix.setdefault(
            risk.asset_id,
            {
                "asset_id": risk.asset_id,
                "hostname": asset.hostname if asset else None,
                "categories": {c: {"count": 0, "max_residual": 0} for c in STRIDE},
            },
        )
        for category in risk.stride or []:
            if category in row["categories"]:
                cell = row["categories"][category]
                cell["count"] += 1
                cell["max_residual"] = max(cell["max_residual"], risk.residual_score)
    return sorted(matrix.values(), key=lambda r: r["hostname"] or "")


def spof_report(db: Session) -> list[dict]:
    return spof.analyse(dependency_nodes(db))
