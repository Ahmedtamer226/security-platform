"""Live risk updates (SRS M10-03, M10-04).

- A verified finding creates a risk item and raises inherent risk on its asset.
- An EXECUTED containment lowers residual risk on the related risks.

Both run inside the caller's transaction, so the finding/incident, the risk change, the
risk history and the audit event are committed together or not at all. Idempotency has
two layers: the caller refuses duplicate finding IDs / non-increasing incident revisions,
and RiskEvent's unique (risk_id, source_type, source_id) refuses a second application.
"""

from __future__ import annotations

import json
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.finding import Finding
from app.models.risk import RiskEvent, RiskItem
from app.modules.risk_engine import methodologies, scoring
from app.modules.risk_engine.spof import Node, transitive_dependents
from app.repositories import risks as risk_repo
from app.schemas.common import utcnow
from app.schemas.incident import IncidentIn


def risk_to_dict(risk: RiskItem) -> dict:
    return {
        "risk_id": risk.risk_id,
        "asset_id": risk.asset_id,
        "finding_id": risk.finding_id,
        "exercise_run_id": risk.exercise_run_id,
        "title": risk.title,
        "vulnerability": risk.vulnerability,
        "stride": risk.stride,
        "methodology": risk.methodology,
        "risk_owner": risk.risk_owner,
        "existing_controls": risk.existing_controls,
        "inherent": {
            "likelihood": risk.inherent_likelihood,
            "impact": risk.inherent_impact,
            "score": risk.inherent_score,
            "rating": risk.inherent_rating,
        },
        "residual": {
            "likelihood": risk.residual_likelihood,
            "impact": risk.residual_impact,
            "score": risk.residual_score,
            "rating": risk.residual_rating,
        },
        "status": risk.status,
        "treatment_status": risk.treatment_status,
        "created_at": risk.created_at.isoformat(),
        "last_assessed_at": risk.last_assessed_at.isoformat(),
    }


def event_to_dict(event: RiskEvent) -> dict:
    return {
        "event_id": event.event_id,
        "risk_id": event.risk_id,
        "source_type": event.source_type.split(".")[0],  # "incident.r2" -> "incident"
        "source_id": event.source_id,
        "inherent_before": event.inherent_before,
        "inherent_after": event.inherent_after,
        "residual_before": event.residual_before,
        "residual_after": event.residual_after,
        "asset_exposure_before": event.asset_exposure_before,
        "asset_exposure_after": event.asset_exposure_after,
        "rationale": json.loads(event.rationale),
        "created_at": event.created_at.isoformat(),
    }


def dependency_nodes(db: Session) -> dict[str, Node]:
    rows = db.scalars(select(Asset).where(Asset.status == "active"))
    return {
        a.asset_id: Node(a.asset_id, a.hostname, a.criticality_tier, tuple(a.depends_on or ()))
        for a in rows
    }


def spof_dependents(db: Session, asset_id: str) -> int:
    return len(transitive_dependents(dependency_nodes(db)).get(asset_id, set()))


def context_for(
    db: Session, asset: Asset, cvss_score: float, cvss_vector: str
) -> methodologies.RiskContext:
    return methodologies.RiskContext(
        criticality_tier=asset.criticality_tier,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        verified=True,
        asset_type=asset.asset_type,
        department=asset.department,
        applicable_standards=tuple(asset.applicable_standards or ()),
        spof_dependents=spof_dependents(db, asset.asset_id),
    )


def apply_finding(
    db: Session,
    finding: Finding,
    asset: Asset,
    methodology_id: str = methodologies.DEFAULT_METHODOLOGY,
) -> RiskItem:
    """Create the risk item for a newly accepted finding and record the increase."""
    exposure_before = risk_repo.asset_exposure(db, asset.asset_id)
    method = methodologies.get(methodology_id)
    inherent = method.assess(context_for(db, asset, finding.cvss_score, finding.cvss_vector))
    now = utcnow()
    risk = RiskItem(
        risk_id=str(uuid.uuid4()),
        asset_id=asset.asset_id,
        finding_id=finding.finding_id,
        exercise_run_id=finding.exercise_run_id,
        title=finding.title,
        vulnerability=finding.cwe,
        stride=list(finding.payload.get("stride", [])),
        methodology=method.id,
        risk_owner=asset.business_owner,
        existing_controls=[],
        inherent_likelihood=inherent.likelihood,
        inherent_impact=inherent.impact,
        inherent_score=inherent.score,
        inherent_rating=inherent.rating,
        # No treatment yet, so residual starts equal to inherent.
        residual_likelihood=inherent.likelihood,
        residual_impact=inherent.impact,
        residual_score=inherent.score,
        residual_rating=inherent.rating,
        status="open",
        treatment_status="untreated",
        created_at=now,
        last_assessed_at=now,
    )
    db.add(risk)
    # Insert the risk row before its history event: RiskEvent.risk_id is a foreign key,
    # and without an ORM relationship SQLAlchemy does not order these inserts for us.
    db.flush()
    db.add(
        RiskEvent(
            event_id=str(uuid.uuid4()),
            risk_id=risk.risk_id,
            asset_id=asset.asset_id,
            source_type="finding",
            source_id=finding.finding_id,
            inherent_before=None,
            inherent_after=inherent.score,
            residual_before=None,
            residual_after=inherent.score,
            asset_exposure_before=exposure_before,
            asset_exposure_after=exposure_before + inherent.score,
            rationale=json.dumps(
                {
                    **inherent.as_dict(),
                    "criticality_tier": asset.criticality_tier,
                    "cvss_score": finding.cvss_score,
                    "cvss_vector": finding.cvss_vector,
                    "formula": "likelihood x impact",
                }
            ),
            created_at=now,
        )
    )
    return risk


def select_methodology(
    db: Session, risk: RiskItem, finding: Finding, asset: Asset, methodology_id: str
) -> None:
    """M10-01: rescore one register entry with the method a person selected.

    Points already removed by containment or treatment (inherent minus residual) are kept;
    history is appended, never rewritten.
    """
    method = methodologies.get(methodology_id)
    new = method.assess(context_for(db, asset, finding.cvss_score, finding.cvss_vector))
    previous = risk.methodology
    likelihood_held = risk.inherent_likelihood - risk.residual_likelihood
    impact_held = risk.inherent_impact - risk.residual_impact
    inherent_before, residual_before = risk.inherent_score, risk.residual_score
    exposure_before = risk_repo.asset_exposure(db, asset.asset_id)
    now = utcnow()
    risk.methodology = method.id
    risk.inherent_likelihood, risk.inherent_impact = new.likelihood, new.impact
    risk.inherent_score, risk.inherent_rating = new.score, new.rating
    residual = scoring.RiskScore(
        max(1, new.likelihood - likelihood_held), max(1, new.impact - impact_held)
    )
    risk.residual_likelihood, risk.residual_impact = residual.likelihood, residual.impact
    risk.residual_score = residual.score
    risk.residual_rating = method.rating(residual.likelihood, residual.impact)
    risk.last_assessed_at = now
    db.flush()
    db.add(
        RiskEvent(
            event_id=str(uuid.uuid4()),
            risk_id=risk.risk_id,
            asset_id=asset.asset_id,
            source_type="methodology",
            source_id=str(uuid.uuid4()),
            inherent_before=inherent_before,
            inherent_after=risk.inherent_score,
            residual_before=residual_before,
            residual_after=risk.residual_score,
            asset_exposure_before=exposure_before,
            asset_exposure_after=risk_repo.asset_exposure(db, asset.asset_id),
            rationale=json.dumps({**new.as_dict(), "previous_methodology": previous}),
            created_at=now,
        )
    )


def _applied_reduction(db: Session, incident_id: str) -> dict[str, int]:
    """Likelihood points this incident currently holds off each risk (sum of its history)."""
    events = db.scalars(
        select(RiskEvent).where(
            RiskEvent.source_type.startswith("incident"), RiskEvent.source_id == incident_id
        )
    )
    held: dict[str, int] = {}
    for event in events:
        detail = json.loads(event.rationale)
        change = detail["likelihood_before"] - detail["likelihood_after"]
        held[event.risk_id] = held.get(event.risk_id, 0) + change
    return held


def apply_containment(
    db: Session, incident_id: str, incident: IncidentIn, asset: Asset
) -> tuple[list[RiskItem], bool]:
    """Make residual risk match the latest revision of an incident (M10-04).

    Returns (risks that changed, whether the incident still holds any reduction). Only an
    'executed' containment reduces risk; a later patched retest adds its bonus, and a
    rollback gives back exactly what was taken. History is append-only.

    Target risks: the risks of `related_finding_ids` when Blue lists them; otherwise all
    open risks on the asset in the same exercise.
    """
    held = _applied_reduction(db, incident_id)
    if incident.containment_status != "executed":
        targets = []
    elif incident.related_finding_ids:
        targets = [
            r
            for r in risk_repo.for_findings(db, incident.related_finding_ids)
            if r.status == "open"
        ]
    else:
        targets = risk_repo.open_for_asset(db, asset.asset_id, incident.exercise_run_id)
    wanted = {r.risk_id: r for r in targets}
    for risk_id in held:  # no longer a target (rollback): give its points back
        if risk_id not in wanted and (risk := db.get(RiskItem, risk_id)) and risk.status == "open":
            wanted[risk_id] = risk

    patched = {
        r.finding_id
        for r in incident.poc_retests
        if r.result == "patched" and r.control_check == "passed"
    }
    targeted = {r.risk_id for r in targets}
    changed: list[RiskItem] = []
    now = utcnow()
    for risk in wanted.values():
        have = held.get(risk.risk_id, 0)
        want = 0
        if risk.risk_id in targeted:
            full = scoring.RiskScore(5, risk.residual_impact)
            after = scoring.residual_after_containment(
                full, incident.containment_action, risk.finding_id in patched
            )
            want = full.likelihood - after.likelihood
        current = scoring.RiskScore(risk.residual_likelihood, risk.residual_impact)
        likelihood = min(
            risk.inherent_likelihood, max(1, current.likelihood - (want - have))
        )
        if likelihood == current.likelihood:
            continue
        new = scoring.RiskScore(likelihood, current.impact)
        held[risk.risk_id] = have + current.likelihood - likelihood
        new_rating = methodologies.get(risk.methodology).rating(new.likelihood, new.impact)
        exposure_before = risk_repo.asset_exposure(db, asset.asset_id)
        risk.residual_likelihood = new.likelihood
        risk.residual_score = new.score
        risk.residual_rating = new_rating
        risk.last_assessed_at = now
        db.add(
            RiskEvent(
                event_id=str(uuid.uuid4()),
                risk_id=risk.risk_id,
                asset_id=asset.asset_id,
                source_type=f"incident.r{incident.revision}"[:16],  # one event per revision
                source_id=incident_id,
                inherent_before=risk.inherent_score,
                inherent_after=risk.inherent_score,
                residual_before=current.score,
                residual_after=new.score,
                asset_exposure_before=exposure_before,
                asset_exposure_after=exposure_before - (current.score - new.score),
                rationale=json.dumps(
                    {
                        "methodology": risk.methodology,
                        "containment_action": incident.containment_action,
                        "containment_status": incident.containment_status,
                        "incident_revision": incident.revision,
                        "patched_retest": risk.finding_id in patched,
                        "likelihood_before": current.likelihood,
                        "likelihood_after": new.likelihood,
                    }
                ),
                created_at=now,
            )
        )
        db.flush()  # make the new residual visible to the next exposure calculation
        changed.append(risk)
    return changed, any(v > 0 for v in held.values())

