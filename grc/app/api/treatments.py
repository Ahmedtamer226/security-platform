"""M11 risk treatment, optimizer and the CISO approval queue."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.authentication import Principal, require
from app.core.permissions import Perm
from app.database.session import get_db
from app.modules.approvals import service as approvals
from app.modules.treatment import service as svc
from app.schemas.treatment import (
    Decision,
    OptimizeRequest,
    PolicyExceptionCreate,
    TreatmentCreate,
    TreatmentUpdate,
    Withdrawal,
)

router = APIRouter(prefix="/api/v1", tags=["treatment"])


@router.get("/treatments")
def list_treatments(
    risk_id: Annotated[str | None, Query(max_length=36)] = None,
    status: Annotated[str | None, Query(max_length=24)] = None,
    _: Principal = Depends(require(Perm.TREATMENT_READ)),
    db: Session = Depends(get_db),
) -> list[dict]:
    return [svc.to_dict(p) for p in svc.list_plans(db, risk_id, status)]


@router.post(
    "/treatments", status_code=201, summary="Create a plan; 'accept' goes to PENDING_CISO_APPROVAL"
)
def create_treatment(
    body: TreatmentCreate,
    principal: Principal = Depends(require(Perm.TREATMENT_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.to_dict(svc.create(db, principal, body.model_dump()))


@router.get("/treatments/{treatment_id}")
def get_treatment(
    treatment_id: str,
    _: Principal = Depends(require(Perm.TREATMENT_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.to_dict(svc.get(db, treatment_id))


@router.patch("/treatments/{treatment_id}")
def update_treatment(
    treatment_id: str,
    body: TreatmentUpdate,
    principal: Principal = Depends(require(Perm.TREATMENT_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    changes = body.model_dump(exclude_unset=True)
    return svc.to_dict(svc.update(db, principal, treatment_id, changes))


@router.post(
    "/treatments/optimize", summary="PuLP: best risk reduction within the budget (deterministic)"
)
def optimize(
    body: OptimizeRequest,
    principal: Principal = Depends(require(Perm.TREATMENT_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.optimize(db, principal, body.budget, body.treatment_ids, body.apply)


@router.post("/approvals/policy-exceptions", status_code=201)
def request_policy_exception(
    request: Request,
    body: PolicyExceptionCreate,
    principal: Principal = Depends(require(Perm.POLICY_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    created = svc.submit_policy_exception(
        db, principal, body.policy_id, body.title, body.justification, body.valid_until
    )
    return approvals.to_dict(db, created, request.app.state.settings)


@router.get("/approvals", summary="Approval queue (default: pending)")
def list_approvals(
    request: Request,
    status: Annotated[
        str | None, Query(pattern="^(PENDING_CISO_APPROVAL|APPROVED|REJECTED|WITHDRAWN)$")
    ] = "PENDING_CISO_APPROVAL",
    request_type: Annotated[
        str | None, Query(pattern="^(risk_acceptance|policy_exception|bia_approval|aar_signoff)$")
    ] = None,
    _: Principal = Depends(require(Perm.APPROVAL_READ)),
    db: Session = Depends(get_db),
) -> list[dict]:
    return [
        approvals.to_dict(db, r, request.app.state.settings)
        for r in approvals.list_requests(db, status, request_type)
    ]


@router.get("/approvals/{request_id}", summary="Request with full history and signature check")
def get_approval(
    request: Request,
    request_id: str,
    _: Principal = Depends(require(Perm.APPROVAL_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return approvals.to_dict(
        db, approvals.get(db, request_id), request.app.state.settings, with_events=True
    )


@router.post(
    "/approvals/{request_id}/decision",
    summary="CISO approve/reject with rationale and password confirmation",
)
def decide(
    request: Request,
    request_id: str,
    body: Decision,
    principal: Principal = Depends(require(Perm.APPROVAL_DECIDE)),
    db: Session = Depends(get_db),
) -> dict:
    decided = approvals.decide(
        db,
        request.app.state.settings,
        principal,
        request_id,
        body.decision,
        body.rationale,
        body.password,
    )
    return approvals.to_dict(db, decided, request.app.state.settings, with_events=True)


@router.post("/approvals/{request_id}/withdraw", summary="Requester withdraws a pending request")
def withdraw(
    request: Request,
    request_id: str,
    body: Withdrawal,
    principal: Principal = Depends(require(Perm.APPROVAL_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return approvals.to_dict(
        db,
        approvals.withdraw(db, principal, request_id, body.note),
        request.app.state.settings,
        with_events=True,
    )
