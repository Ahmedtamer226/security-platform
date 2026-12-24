"""API-04 (POST, Blue) and incident reads for the GRC UI."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core import audit
from app.core.authentication import Principal, require
from app.core.exceptions import APIError
from app.core.permissions import Perm
from app.database.session import get_db
from app.modules.gateway import incident_service as svc
from app.schemas.common import UUID4_PATTERN
from app.schemas.incident import IncidentAccepted, IncidentIn

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])


@router.post(
    "",
    response_model=IncidentAccepted,
    status_code=201,
    responses={200: {"model": IncidentAccepted, "description": "Higher revision applied"}},
    summary="API-04: receive an incident or a higher revision of one",
)
def submit_incident(
    body: IncidentIn,
    request: Request,
    principal: Principal = Depends(require(Perm.INCIDENT_CREATE)),
    db: Session = Depends(get_db),
) -> JSONResponse:
    request_id = getattr(request.state, "request_id", None)
    try:
        status_code, result = svc.submit(db, principal, body, request_id)
    except APIError as exc:
        db.rollback()
        audit.record_now(
            request.app.state.session_factory,
            principal.audit_actor,
            "incident.rejected",
            "incident",
            body.incident_id,
            outcome="failure",
            details={
                "code": exc.code,
                "field": exc.field,
                "status": exc.status_code,
                "revision": body.revision,
            },
            exercise_run_id=body.exercise_run_id,
            request_id=request_id,
        )
        raise
    return JSONResponse(status_code=status_code, content=result)


@router.get("")
def list_incidents(
    exercise_run_id: Annotated[str | None, Query(pattern=UUID4_PATTERN)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    _: Principal = Depends(require(Perm.INCIDENT_READ)),
    db: Session = Depends(get_db),
) -> list[dict]:
    return svc.list_incidents(db, exercise_run_id, limit)


@router.get("/{incident_id}")
def get_incident(
    incident_id: str,
    _: Principal = Depends(require(Perm.INCIDENT_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.get_incident(db, incident_id)
