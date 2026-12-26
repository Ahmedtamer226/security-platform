"""AI model governance registry (SRS M08-04; ISO/IEC 42001 and Egypt PDPL context).

Records every AI model the platform uses: purpose, owner, data categories, retention,
processing location, risks, prompt-injection and security controls, evaluation results
and applicable requirements. Registration and edits are admin actions; approval is a
human CISO decision. Any substantive edit to an approved model sends it back to review.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import audit
from app.core.authentication import Principal
from app.core.exceptions import APIError, not_found
from app.models.ai_model import AIModel
from app.schemas.common import format_utc, utcnow

FIXTURE = Path("grc") / "ai_models.json"
FIELDS = (
    "name",
    "version",
    "team",
    "purpose",
    "owner",
    "input_data_categories",
    "data_retention",
    "processing_location",
    "risks",
    "prompt_injection_controls",
    "security_controls",
    "evaluation_results",
    "applicable_requirements",
    "autonomy_privilege_limits",
    "data_minimisation",
    "privacy_compliance",
)


def to_dict(m: AIModel) -> dict:
    return {
        "model_id": m.model_id,
        **{f: getattr(m, f) for f in FIELDS},
        "approval_status": m.approval_status,
        "reviewed_by": m.reviewed_by,
        "reviewed_at": format_utc(m.reviewed_at) if m.reviewed_at else None,
        "review_notes": m.review_notes,
        "created_at": format_utc(m.created_at),
        "updated_at": format_utc(m.updated_at),
    }


def _get(db: Session, model_id: str) -> AIModel:
    model = db.get(AIModel, model_id)
    if model is None:
        raise not_found("Unknown model_id", "model_id")
    return model


def create(db: Session, principal: Principal | None, data: dict) -> AIModel:
    now = utcnow()
    model = AIModel(
        model_id=data.pop("model_id", None) or str(uuid.uuid4()),
        **data,
        approval_status="pending_review",
        created_at=now,
        updated_at=now,
    )
    db.add(model)
    actor = principal.audit_actor if principal else audit.Actor("system", "system")
    audit.record(
        db,
        actor,
        "ai_model.registered",
        "ai_model",
        model.model_id,
        details={"name": model.name, "version": model.version, "team": model.team},
    )
    db.commit()
    return model


def update(db: Session, principal: Principal, model_id: str, changes: dict) -> AIModel:
    model = _get(db, model_id)
    before = {k: getattr(model, k) for k in changes}
    for key, value in changes.items():
        setattr(model, key, value)
    if changes and model.approval_status == "approved":
        model.approval_status = "pending_review"  # the approved configuration changed
    model.updated_at = utcnow()
    audit.record(
        db,
        principal.audit_actor,
        "ai_model.updated",
        "ai_model",
        model_id,
        details={"before": before, "after": changes},
    )
    db.commit()
    return model


def review(db: Session, principal: Principal, model_id: str, decision: str, notes: str) -> AIModel:
    if principal.kind != "human":
        raise APIError(403, "forbidden", "Only a human CISO can review AI models")
    model = _get(db, model_id)
    if model.approval_status not in ("pending_review", "rejected", "approved"):
        raise APIError(409, "conflict", f"Cannot review a model in status {model.approval_status}")
    model.approval_status = {"approve": "approved", "reject": "rejected", "retire": "retired"}[
        decision
    ]
    model.reviewed_by = principal.actor
    model.reviewed_at = utcnow()
    model.review_notes = notes
    model.updated_at = model.reviewed_at
    audit.record(
        db,
        principal.audit_actor,
        f"ai_model.{model.approval_status}",
        "ai_model",
        model_id,
        details={"notes": notes},
    )
    db.commit()
    return model


def list_models(db: Session, team: str | None) -> list[AIModel]:
    stmt = select(AIModel)
    if team:
        stmt = stmt.where(AIModel.team == team)
    return list(db.scalars(stmt.order_by(AIModel.team, AIModel.name)))


def load_fixture(db: Session, fixtures_dir: Path) -> int:
    if db.scalar(select(AIModel).limit(1)) is not None:
        return 0
    path = fixtures_dir / FIXTURE
    if not path.exists():
        return 0
    items = json.loads(path.read_text(encoding="utf-8"))["models"]
    for item in items:
        create(db, None, {k: item[k] for k in ("model_id", *FIELDS) if k in item})
    return len(items)
