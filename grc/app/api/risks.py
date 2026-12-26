"""Risk register, methodologies, risk analysis (STRIDE, SPOF), dashboard and audit reads."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import audit
from app.core.authentication import Principal, require
from app.core.exceptions import APIError, not_found
from app.core.permissions import Perm
from app.database.session import get_db
from app.models.asset import Asset
from app.models.audit import AuditEvent
from app.models.finding import Finding
from app.models.risk import RiskItem
from app.modules.risk_engine import dashboard, methodologies, threat_model
from app.modules.risk_engine.service import (
    context_for,
    event_to_dict,
    risk_to_dict,
    select_methodology,
)
from app.repositories import risks as risk_repo
from app.schemas.common import UUID4_PATTERN, format_utc, utcnow
from app.schemas.risk import MethodologySelect, RiskUpdate

router = APIRouter(prefix="/api/v1", tags=["risks", "audit"])


@router.get("/risks")
def list_risks(
    asset_id: Annotated[str | None, Query(pattern=UUID4_PATTERN)] = None,
    rating: Annotated[str | None, Query(pattern="^(low|medium|high|critical)$")] = None,
    status: Annotated[str | None, Query(pattern="^(open|closed|accepted)$")] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    _: Principal = Depends(require(Perm.RISK_READ)),
    db: Session = Depends(get_db),
) -> dict:
    rows, total = risk_repo.list_items(
        db, asset_id=asset_id, rating=rating, status=status, limit=limit, offset=offset
    )
    return {"items": [risk_to_dict(r) for r in rows], "total": total}


@router.get("/risks/{risk_id}/history", summary="Before/after values for every change")
def risk_history(
    risk_id: str, _: Principal = Depends(require(Perm.RISK_READ)), db: Session = Depends(get_db)
) -> dict:
    risk = db.get(RiskItem, risk_id)
    if risk is None:
        raise not_found("Unknown risk_id", "risk_id")
    return {
        "risk": risk_to_dict(risk),
        "events": [event_to_dict(e) for e in risk_repo.history(db, risk_id)],
    }


def _risk_or_404(db: Session, risk_id: str) -> RiskItem:
    risk = db.get(RiskItem, risk_id)
    if risk is None:
        raise not_found("Unknown risk_id", "risk_id")
    return risk


@router.patch("/risks/{risk_id}", summary="Edit owner, existing controls or status")
def update_risk(
    risk_id: str,
    body: RiskUpdate,
    principal: Principal = Depends(require(Perm.RISK_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    risk = _risk_or_404(db, risk_id)
    changes = body.model_dump(exclude_unset=True)
    reason = changes.pop("closure_reason", None)
    before = {k: getattr(risk, k) for k in changes}
    for key, value in changes.items():
        setattr(risk, key, value)
    risk.last_assessed_at = utcnow()
    audit.record(
        db,
        principal.audit_actor,
        "risk.updated",
        "risk",
        risk_id,
        details={"before": before, "after": changes, "closure_reason": reason},
        exercise_run_id=risk.exercise_run_id,
    )
    db.commit()
    return risk_to_dict(risk)


@router.get("/risk-methodologies", summary="Available methodologies and the active one")
def list_methodologies(request: Request, _: Principal = Depends(require(Perm.RISK_READ))) -> dict:
    active = request.app.state.settings.risk_methodology
    return {
        "active": active,
        "items": [
            {
                "id": m.id,
                "name": m.name,
                "description": m.description,
                "weights": m.weights,
                "active": m.id == active,
            }
            for m in methodologies.REGISTRY.values()
        ],
        "note": "Models inspired by ISO/IEC 27005, NIST SP 800-30, OCTAVE Allegro, CRAMM, "
        "MEHARI and EBIOS RM; not the official formulas of those methods.",
    }


@router.get("/threat-model", summary="STRIDE threats and SPOFs from the architecture graph")
def get_threat_model(
    asset_id: Annotated[str | None, Query(pattern=UUID4_PATTERN)] = None,
    _: Principal = Depends(require(Perm.RISK_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return threat_model.build(db, asset_id)


@router.post(
    "/threat-model/{asset_id}/ai-suggestions",
    summary="AI-suggested extra threats for one asset (stores nothing)",
)
def suggest_threats(
    request: Request,
    asset_id: str,
    principal: Principal = Depends(require(Perm.RISK_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return threat_model.suggest(db, request.app.state.rag, principal, asset_id)


@router.get("/risks/{risk_id}/compare", summary="Assess one risk with every methodology")
def compare_methodologies(
    risk_id: str, _: Principal = Depends(require(Perm.RISK_READ)), db: Session = Depends(get_db)
) -> dict:
    risk = _risk_or_404(db, risk_id)
    finding = db.get(Finding, risk.finding_id) if risk.finding_id else None
    asset = db.get(Asset, risk.asset_id)
    if finding is None or asset is None:
        raise APIError(422, "schema_invalid", "Only finding-based risks can be compared")
    ctx = context_for(db, asset, finding.cvss_score, finding.cvss_vector)
    return {
        "risk_id": risk_id,
        "stored_methodology": risk.methodology,
        "inputs": {
            "criticality_tier": ctx.criticality_tier,
            "cvss_score": ctx.cvss_score,
            "cvss_vector": ctx.cvss_vector,
            "spof_dependents": ctx.spof_dependents,
            "asset_type": ctx.asset_type,
            "applicable_standards": list(ctx.applicable_standards),
        },
        "assessments": methodologies.compare(ctx),
    }


@router.put("/risks/{risk_id}/methodology", summary="Select the methodology that scores a risk")
def set_methodology(
    risk_id: str,
    body: MethodologySelect,
    principal: Principal = Depends(require(Perm.RISK_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    risk = _risk_or_404(db, risk_id)
    finding = db.get(Finding, risk.finding_id) if risk.finding_id else None
    asset = db.get(Asset, risk.asset_id)
    if finding is None or asset is None:
        raise APIError(422, "schema_invalid", "Only finding-based risks can be rescored")
    if body.methodology not in methodologies.REGISTRY:
        raise APIError(422, "schema_invalid", "Unknown methodology", "methodology")
    if body.methodology != risk.methodology:
        previous = risk.methodology
        select_methodology(db, risk, finding, asset, body.methodology)
        audit.record(
            db,
            principal.audit_actor,
            "risk.methodology_selected",
            "risk",
            risk_id,
            details={"from": previous, "to": body.methodology},
        )
        db.commit()
    return risk_to_dict(risk)


@router.get("/dashboard/risk", summary="Executive risk dashboard data")
def risk_dashboard(
    _: Principal = Depends(require(Perm.RISK_READ)), db: Session = Depends(get_db)
) -> dict:
    return dashboard.risk_dashboard(db)


@router.get("/risk-analysis/stride", summary="Open risks per asset per STRIDE category")
def stride(
    asset_id: Annotated[str | None, Query(pattern=UUID4_PATTERN)] = None,
    _: Principal = Depends(require(Perm.RISK_READ)),
    db: Session = Depends(get_db),
) -> list[dict]:
    return dashboard.stride_view(db, asset_id)


@router.get("/risk-analysis/spof", summary="Single points of failure from the dependency graph")
def spof(_: Principal = Depends(require(Perm.RISK_READ)), db: Session = Depends(get_db)) -> dict:
    return {
        "note": "Redundancy is not modeled: any asset with dependents is a potential SPOF.",
        "items": dashboard.spof_report(db),
    }


@router.get("/audit-events")
def list_audit_events(
    action: Annotated[str | None, Query(max_length=64)] = None,
    resource_type: Annotated[str | None, Query(max_length=32)] = None,
    exercise_run_id: Annotated[str | None, Query(pattern=UUID4_PATTERN)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    _: Principal = Depends(require(Perm.AUDIT_READ)),
    db: Session = Depends(get_db),
) -> list[dict]:
    stmt = select(AuditEvent)
    if action:
        stmt = stmt.where(AuditEvent.action == action)
    if resource_type:
        stmt = stmt.where(AuditEvent.resource_type == resource_type)
    if exercise_run_id:
        stmt = stmt.where(AuditEvent.exercise_run_id == exercise_run_id)
    rows = db.scalars(stmt.order_by(AuditEvent.timestamp.desc()).limit(limit))
    return [
        {
            "event_id": e.event_id,
            "timestamp": format_utc(e.timestamp, micro=True),
            "actor": e.actor,
            "role": e.role,
            "action": e.action,
            "resource_type": e.resource_type,
            "resource_id": e.resource_id,
            "outcome": e.outcome,
            "exercise_run_id": e.exercise_run_id,
            "metadata": e.details,
        }
        for e in rows
    ]
