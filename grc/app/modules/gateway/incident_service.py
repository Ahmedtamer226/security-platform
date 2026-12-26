"""API-04: receive incidents (with revisions) from Blue.

Revision rules (Shared Technical Standards §4, §6.3):
  first receipt                -> 201 accepted
  higher revision              -> 200 updated (full incident resent, highest kept)
  same revision                -> 409 duplicate   (stored record returned)
  lower revision               -> 409 stale_revision (stored record returned)
Residual risk is lowered ONCE: on the first revision whose containment_status is
'executed'. Incidents (and revisions) are accepted after the exercise has ended.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import audit
from app.core.authentication import Principal
from app.core.exceptions import APIError, not_found, schema_error
from app.models.exercise import Exercise
from app.models.finding import Finding
from app.models.incident import Incident, IncidentRevision
from app.models.risk import RiskEvent, RiskItem
from app.modules.gateway.validation import validate_incident
from app.modules.risk_engine import service as risk_service
from app.repositories import assets as asset_repo
from app.schemas.common import format_utc, utcnow
from app.schemas.incident import IncidentIn

TIERS_NEEDING_APPROVAL = (1, 2)


def _summary(inc: Incident, status: str, residual_updated: bool) -> dict:
    return {
        "incident_id": inc.incident_id,
        "exercise_run_id": inc.exercise_run_id,
        "revision": inc.revision,
        "status": status,
        "residual_risk_updated": residual_updated,
    }


def _conflict(existing: Incident, code: str, message: str) -> APIError:
    return APIError(
        409,
        code,
        message,
        "/revision",
        extra={
            "record": {
                **_summary(existing, "duplicate" if code == "duplicate" else "stale", False),
                "updated_at": format_utc(existing.updated_at, micro=True),
            }
        },
    )


def _check_references(db: Session, inc: IncidentIn) -> None:
    for index, finding_id in enumerate(inc.related_finding_ids):
        f = db.get(Finding, finding_id)
        if f is None or f.asset_id != inc.asset_id or f.exercise_run_id != inc.exercise_run_id:
            raise schema_error(
                "related finding must exist on the same asset and exercise",
                f"/related_finding_ids/{index}",
            )
    for index, retest in enumerate(inc.poc_retests):
        f = db.get(Finding, retest.finding_id)
        if f is None or f.poc_id != retest.poc_id:
            raise schema_error(
                "poc_retest must reference a stored finding and its poc_id", f"/poc_retests/{index}"
            )


def _last_change(db: Session, risk: RiskItem, inc: IncidentIn) -> int:
    event = db.scalar(
        select(RiskEvent).where(
            RiskEvent.risk_id == risk.risk_id,
            RiskEvent.source_id == inc.incident_id,
            RiskEvent.source_type == f"incident.r{inc.revision}"[:16],
        )
    )
    return event.residual_after - event.residual_before


def submit(
    db: Session, principal: Principal, inc: IncidentIn, request_id: str | None
) -> tuple[int, dict]:
    validate_incident(inc)

    existing = db.scalar(
        select(Incident).where(Incident.incident_id == inc.incident_id).with_for_update()
    )
    if existing is not None:
        if existing.exercise_run_id != inc.exercise_run_id:
            raise schema_error(
                "exercise_run_id cannot change between revisions", "/exercise_run_id"
            )
        if existing.asset_id != inc.asset_id:
            raise schema_error("asset_id cannot change between revisions", "/asset_id")
        if inc.revision == existing.revision:
            raise _conflict(existing, "duplicate", "This revision was already accepted")
        if inc.revision < existing.revision:
            raise _conflict(
                existing,
                "stale_revision",
                f"Stored revision is {existing.revision}; send a higher one",
            )

    if db.get(Exercise, inc.exercise_run_id) is None:
        raise not_found("Unknown exercise_run_id", "/exercise_run_id")
    asset = asset_repo.get(db, inc.asset_id)
    if asset is None:
        raise not_found("Unknown asset_id", "/asset_id")
    if (
        inc.containment_status == "executed"
        and asset.criticality_tier in TIERS_NEEDING_APPROVAL
        and not inc.approved_by
    ):
        raise schema_error(
            "approved_by is required for executed containment on tier 1-2 assets",
            "/approved_by",
        )
    _check_references(db, inc)

    now = utcnow()
    payload = inc.model_dump(mode="json")
    for optional in ("alert_explanations", "recommendation_reason"):
        if payload.get(optional) is None:  # keep older senders' resends identical
            payload.pop(optional, None)
    if existing is None:
        row = Incident(
            incident_id=inc.incident_id,
            exercise_run_id=inc.exercise_run_id,
            asset_id=inc.asset_id,
            revision=inc.revision,
            containment_action=inc.containment_action,
            containment_status=inc.containment_status,
            residual_applied=False,
            payload=payload,
            first_received_at=now,
            updated_at=now,
        )
        db.add(row)
        db.flush()  # the incident row must exist before its first revision row (FK)
        status_code, status = 201, "accepted"
    else:
        row = existing
        row.revision = inc.revision
        row.containment_action = inc.containment_action
        row.containment_status = inc.containment_status
        row.payload = payload
        row.updated_at = now
        status_code, status = 200, "updated"
    db.add(
        IncidentRevision(
            incident_id=inc.incident_id, revision=inc.revision, payload=payload, received_at=now
        )
    )
    db.flush()

    changed = []
    if inc.containment_status == "executed" or row.residual_applied:
        changed, row.residual_applied = risk_service.apply_containment(
            db, row.incident_id, inc, asset
        )
        if changed:
            row.residual_applied_revision = inc.revision

    audit.record(
        db,
        principal.audit_actor,
        "incident.received" if status_code == 201 else "incident.revised",
        "incident",
        inc.incident_id,
        details={
            "revision": inc.revision,
            "asset_id": inc.asset_id,
            "containment_action": inc.containment_action,
            "containment_status": inc.containment_status,
            "approved_by": inc.approved_by,
            "risks_reduced": len(changed),
        },
        exercise_run_id=inc.exercise_run_id,
        request_id=request_id,
    )
    for risk in changed:
        audit.record(
            db,
            principal.audit_actor,
            "risk.residual_decreased" if _last_change(db, risk, inc) < 0
            else "risk.residual_increased",
            "risk",
            risk.risk_id,
            details={
                "incident_id": inc.incident_id,
                "residual_score": risk.residual_score,
                "rating": risk.residual_rating,
            },
            exercise_run_id=inc.exercise_run_id,
            request_id=request_id,
        )
    try:
        db.commit()
    except IntegrityError:
        db.rollback()  # a concurrent identical revision won the race
        stored = db.get(Incident, inc.incident_id)
        if stored is not None:
            raise _conflict(stored, "duplicate", "This revision was already accepted") from None
        raise
    return status_code, _summary(row, status, bool(changed))


def list_incidents(db: Session, exercise_run_id: str | None, limit: int) -> list[dict]:
    stmt = select(Incident)
    if exercise_run_id:
        stmt = stmt.where(Incident.exercise_run_id == exercise_run_id)
    rows = db.scalars(stmt.order_by(Incident.updated_at.desc()).limit(limit))
    return [
        {
            **r.payload,
            "residual_applied": r.residual_applied,
            "updated_at": format_utc(r.updated_at, micro=True),
        }
        for r in rows
    ]


def get_incident(db: Session, incident_id: str) -> dict:
    row = db.get(Incident, incident_id)
    if row is None:
        raise not_found("Unknown incident_id", "incident_id")
    revisions = db.scalars(
        select(IncidentRevision)
        .where(IncidentRevision.incident_id == incident_id)
        .order_by(IncidentRevision.revision)
    )
    return {
        **row.payload,
        "residual_applied": row.residual_applied,
        "residual_applied_revision": row.residual_applied_revision,
        "revisions": [
            {
                "revision": r.revision,
                "containment_status": r.payload["containment_status"],
                "received_at": format_utc(r.received_at, micro=True),
            }
            for r in revisions
        ],
    }
