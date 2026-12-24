"""AI governance registry routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.authentication import Principal, require
from app.core.permissions import Perm
from app.database.session import get_db
from app.modules.ai_governance import service as svc
from app.schemas.ai_model import AIModelCreate, AIModelUpdate, ReviewRequest

router = APIRouter(prefix="/api/v1/ai-models", tags=["ai-governance"])


@router.get("")
def list_models(
    team: Annotated[str | None, Query(pattern="^(red|blue|grc)$")] = None,
    _: Principal = Depends(require(Perm.AI_GOV_READ)),
    db: Session = Depends(get_db),
) -> list[dict]:
    return [svc.to_dict(m) for m in svc.list_models(db, team)]


@router.get("/{model_id}")
def get_model(
    model_id: str, _: Principal = Depends(require(Perm.AI_GOV_READ)), db: Session = Depends(get_db)
) -> dict:
    return svc.to_dict(svc._get(db, model_id))


@router.post("", status_code=201)
def register_model(
    body: AIModelCreate,
    principal: Principal = Depends(require(Perm.AI_GOV_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.to_dict(svc.create(db, principal, body.model_dump(mode="json")))


@router.patch("/{model_id}", summary="Edit; an approved model goes back to review")
def update_model(
    model_id: str,
    body: AIModelUpdate,
    principal: Principal = Depends(require(Perm.AI_GOV_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    changes = body.model_dump(mode="json", exclude_unset=True)
    return svc.to_dict(svc.update(db, principal, model_id, changes))


@router.post("/{model_id}/review", summary="CISO approves, rejects or retires (humans only)")
def review_model(
    model_id: str,
    body: ReviewRequest,
    principal: Principal = Depends(require(Perm.APPROVAL_DECIDE)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.to_dict(svc.review(db, principal, model_id, body.decision, body.notes))
