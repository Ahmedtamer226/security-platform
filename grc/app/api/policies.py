"""Policy hierarchy routes (generate, edit, submit, CISO decision)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.authentication import Principal, require
from app.core.permissions import Perm
from app.database.session import get_db
from app.modules.policy import service as svc
from app.schemas.policy import DecisionRequest, EditRequest, GenerateRequest

router = APIRouter(prefix="/api/v1/policies", tags=["policies"])


@router.post(
    "/generate",
    status_code=201,
    summary="Draft POLICY -> STANDARD -> SOP from retrieved regulatory text",
)
def generate(
    request: Request,
    body: GenerateRequest,
    principal: Principal = Depends(require(Perm.POLICY_WRITE)),
    db: Session = Depends(get_db),
) -> list[dict]:
    created = svc.generate(
        db,
        request.app.state.rag,
        request.app.state.settings,
        principal,
        body.topic,
        body.framework_ids,
        body.owner,
    )
    return [svc.to_dict(db, p) for p in created]


@router.get("")
def list_policies(
    status: Annotated[
        str | None, Query(pattern="^(draft|in_review|approved|rejected|retired)$")
    ] = None,
    level: Annotated[str | None, Query(pattern="^(policy|standard|sop)$")] = None,
    _: Principal = Depends(require(Perm.POLICY_READ)),
    db: Session = Depends(get_db),
) -> list[dict]:
    return [svc.to_dict(db, p) for p in svc.list_policies(db, status, level)]


@router.get("/{policy_id}", summary="Current version, hierarchy links and full history")
def get_policy(
    policy_id: str, _: Principal = Depends(require(Perm.POLICY_READ)), db: Session = Depends(get_db)
) -> dict:
    return svc.to_dict(db, svc._get(db, policy_id), with_versions=True)


@router.put("/{policy_id}", summary="Human edit: creates a new version")
def edit_policy(
    policy_id: str,
    body: EditRequest,
    principal: Principal = Depends(require(Perm.POLICY_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    policy = svc.edit(db, principal, policy_id, body.body, body.change_note, body.title, body.owner)
    return svc.to_dict(db, policy)


@router.post("/{policy_id}/submit", summary="Send a draft for CISO review")
def submit_policy(
    policy_id: str,
    principal: Principal = Depends(require(Perm.POLICY_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.to_dict(db, svc.submit(db, principal, policy_id))


@router.post("/{policy_id}/decision", summary="CISO approves or rejects (humans only)")
def decide_policy(
    policy_id: str,
    body: DecisionRequest,
    principal: Principal = Depends(require(Perm.APPROVAL_DECIDE)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.to_dict(db, svc.decide(db, principal, policy_id, body.decision, body.rationale))
