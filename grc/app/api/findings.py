"""API-03 (POST, Red) and API-03R (GET, Blue)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core import audit
from app.core.authentication import Principal, require
from app.core.exceptions import APIError, schema_error
from app.core.permissions import Perm
from app.database.session import get_db
from app.modules.gateway import finding_service as svc
from app.schemas.common import UTC_TS_PATTERN, UUID4_PATTERN, parse_utc
from app.schemas.finding import FindingAccepted, FindingIn

router = APIRouter(prefix="/api/v1/findings", tags=["findings"])


@router.post(
    "",
    response_model=FindingAccepted,
    status_code=201,
    summary="API-03: receive a verified finding (JSON + SARIF 2.1.0)",
)
def submit_finding(
    body: FindingIn,
    request: Request,
    principal: Principal = Depends(require(Perm.FINDING_CREATE)),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", None)
    try:
        return svc.submit(
            db, principal, body, request_id, request.app.state.settings.risk_methodology
        )
    except APIError as exc:
        db.rollback()
        audit.record_now(
            request.app.state.session_factory,
            principal.audit_actor,
            "finding.rejected",
            "finding",
            body.finding_id,
            outcome="failure",
            details={"code": exc.code, "field": exc.field, "status": exc.status_code},
            exercise_run_id=body.exercise_run_id,
            request_id=request_id,
        )
        raise


@router.get("", summary="API-03R: list findings (oldest first, no SARIF)")
def list_findings(
    exercise_run_id: Annotated[str | None, Query(pattern=UUID4_PATTERN)] = None,
    asset_id: Annotated[str | None, Query(pattern=UUID4_PATTERN)] = None,
    since: Annotated[str | None, Query(pattern=UTC_TS_PATTERN)] = None,
    limit: Annotated[int, Query(ge=1, le=svc.MAX_LIMIT)] = svc.DEFAULT_LIMIT,
    _: Principal = Depends(require(Perm.FINDING_READ)),
    db: Session = Depends(get_db),
) -> dict:
    try:
        since_dt = parse_utc(since) if since else None
    except ValueError as exc:
        raise schema_error("since is not a valid timestamp", "since") from exc
    return svc.list_findings(
        db, exercise_run_id=exercise_run_id, asset_id=asset_id, since=since_dt, limit=limit
    )


@router.get("/{finding_id}", summary="API-03R: one finding, including SARIF")
def get_finding(
    finding_id: str,
    _: Principal = Depends(require(Perm.FINDING_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.get_finding(db, finding_id)
