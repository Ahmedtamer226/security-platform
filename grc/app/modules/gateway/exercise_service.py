"""Exercise management (Shared Technical Standards §3). GRC alone creates the IDs."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import audit
from app.core.authentication import Principal
from app.core.exceptions import APIError, not_found
from app.models.exercise import Exercise
from app.schemas.common import format_utc, utcnow
from app.schemas.exercise import ExerciseOut


def to_out(ex: Exercise) -> ExerciseOut:
    return ExerciseOut(
        exercise_run_id=ex.exercise_run_id,
        name=ex.name,
        status=ex.status,
        started_at=format_utc(ex.started_at),
        ended_at=format_utc(ex.ended_at) if ex.ended_at else None,
        aar_status=ex.aar_status,
    )


def get_active(db: Session) -> Exercise | None:
    return db.scalar(select(Exercise).where(Exercise.status == "active"))


def get_active_or_404(db: Session) -> Exercise:
    ex = get_active(db)
    if ex is None:
        raise not_found("No active exercise")
    return ex


def get_or_404(db: Session, exercise_run_id: str) -> Exercise:
    ex = db.get(Exercise, exercise_run_id)
    if ex is None:
        raise not_found("Unknown exercise_run_id", "/exercise_run_id")
    return ex


def list_all(db: Session) -> list[Exercise]:
    return list(db.scalars(select(Exercise).order_by(Exercise.started_at.desc())))


def _active_conflict(existing: Exercise) -> APIError:
    return APIError(
        409,
        "duplicate",
        "Another exercise is already active",
        None,
        extra={"active_exercise": to_out(existing).model_dump()},
    )


def start(
    db: Session, principal: Principal, name: str, exercise_run_id: str | None = None
) -> Exercise:
    existing = get_active(db)
    if existing is not None:
        raise _active_conflict(existing)
    ex = Exercise(
        exercise_run_id=exercise_run_id or str(uuid.uuid4()),
        name=name,
        status="active",
        started_at=utcnow(),
        started_by=principal.actor,
        aar_status="not_requested",
    )
    db.add(ex)
    audit.record(
        db,
        principal.audit_actor,
        "exercise.created",
        "exercise",
        ex.exercise_run_id,
        details={"name": name},
        exercise_run_id=ex.exercise_run_id,
    )
    try:
        db.commit()
    except IntegrityError as exc:  # lost a race with another start: unique index fired
        db.rollback()
        other = get_active(db)
        if other is not None:
            raise _active_conflict(other) from exc
        raise
    return ex


def end(db: Session, principal: Principal, exercise_run_id: str) -> Exercise:
    """End an exercise and request its After-Action Review. Idempotent."""
    ex = get_or_404(db, exercise_run_id)
    if ex.status == "ended":
        return ex
    ex.status = "ended"
    ex.ended_at = utcnow()
    ex.ended_by = principal.actor
    # The AAR generator (Phase 6) picks up exercises in this state.
    ex.aar_status = "pending"
    audit.record(
        db,
        principal.audit_actor,
        "exercise.ended",
        "exercise",
        exercise_run_id,
        exercise_run_id=exercise_run_id,
    )
    audit.record(
        db,
        principal.audit_actor,
        "aar.requested",
        "exercise",
        exercise_run_id,
        exercise_run_id=exercise_run_id,
    )
    db.commit()
    return ex
