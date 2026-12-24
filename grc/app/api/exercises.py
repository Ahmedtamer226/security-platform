from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from sqlalchemy.orm import Session

from app.core.authentication import Principal, require
from app.core.permissions import Perm
from app.database.session import get_db
from app.modules.continuity import aar_service
from app.modules.gateway import exercise_service as svc
from app.schemas.exercise import ExerciseCreate, ExerciseOut

router = APIRouter(prefix="/api/v1/exercises", tags=["exercises"])


@router.post(
    "",
    response_model=ExerciseOut,
    status_code=201,
    summary="Start an exercise (409 if one is already active)",
)
def start_exercise(
    body: ExerciseCreate,
    principal: Principal = Depends(require(Perm.EXERCISE_WRITE)),
    db: Session = Depends(get_db),
) -> ExerciseOut:
    return svc.to_out(svc.start(db, principal, body.name))


@router.get(
    "/active",
    response_model=ExerciseOut,
    summary="The active exercise (404 if none: Red must not send lab traffic)",
)
def active_exercise(
    _: Principal = Depends(require(Perm.EXERCISE_READ)), db: Session = Depends(get_db)
) -> ExerciseOut:
    return svc.to_out(svc.get_active_or_404(db))


@router.get("", response_model=list[ExerciseOut])
def list_exercises(
    _: Principal = Depends(require(Perm.EXERCISE_READ)), db: Session = Depends(get_db)
) -> list[ExerciseOut]:
    return [svc.to_out(e) for e in svc.list_all(db)]


@router.post(
    "/{exercise_run_id}/end",
    response_model=ExerciseOut,
    summary="End an exercise and request its After-Action Review",
)
def end_exercise(
    request: Request,
    background: BackgroundTasks,
    exercise_run_id: str,
    principal: Principal = Depends(require(Perm.EXERCISE_WRITE)),
    db: Session = Depends(get_db),
) -> ExerciseOut:
    exercise = svc.end(db, principal, exercise_run_id)
    if exercise.aar_status == "pending":
        # Draft AAR from Blue's incident timelines (Phase 6); CISO signs it off later.
        background.add_task(
            aar_service.generate_after_exercise_end,
            request.app.state.session_factory,
            request.app.state.settings,
            exercise_run_id,
            principal.audit_actor,
        )
    return svc.to_out(exercise)
