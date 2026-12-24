"""API-03 (receive findings) and API-03R (Blue reads findings).

Order of checks for POST /api/v1/findings:
 1. schema (Pydantic, in the route)          -> 422 schema_invalid / not_verified
 2. cross-field rules                         -> 422
 3. duplicate finding_id                      -> 409 duplicate + stored record
    (checked before the exercise state, so a Red retry after the exercise ended still
    gets 409, not 422)
 4. exercise exists / asset exists            -> 404
 5. exercise still active                     -> 422 exercise_ended
 6. store + raise inherent risk + audit, one transaction -> 201
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import audit
from app.core.authentication import Principal
from app.core.exceptions import APIError, not_found
from app.models.exercise import Exercise
from app.models.finding import Finding
from app.modules.gateway.validation import validate_finding
from app.modules.risk_engine import service as risk_service
from app.modules.risk_engine.cvss import severity
from app.repositories import assets as asset_repo
from app.repositories import findings as finding_repo
from app.schemas.common import format_utc, parse_utc, utcnow
from app.schemas.finding import FindingIn


def _accepted_body(finding: Finding, status: str, updated: bool) -> dict:
    return {
        "finding_id": finding.finding_id,
        "exercise_run_id": finding.exercise_run_id,
        "status": status,
        "inherent_risk_updated": updated,
    }


def _duplicate(existing: Finding) -> APIError:
    return APIError(
        409,
        "duplicate",
        "finding_id was already accepted; risk not changed again",
        "/finding_id",
        extra={
            "record": {
                **_accepted_body(existing, "duplicate", False),
                "received_at": format_utc(existing.received_at, micro=True),
            }
        },
    )


def submit(
    db: Session,
    principal: Principal,
    finding: FindingIn,
    request_id: str | None,
    methodology_id: str = "iso27005_inspired_v1",
) -> dict:
    validate_finding(finding)

    existing = finding_repo.get(db, finding.finding_id)
    if existing is not None:
        raise _duplicate(existing)

    exercise = db.get(Exercise, finding.exercise_run_id)
    if exercise is None:
        raise not_found("Unknown exercise_run_id", "/exercise_run_id")
    asset = asset_repo.get(db, finding.asset_id)
    if asset is None or asset.status != "active":
        raise not_found("Unknown asset_id", "/asset_id")
    if exercise.status != "active":
        raise APIError(
            422,
            "exercise_ended",
            "The exercise has ended; new findings are refused",
            "/exercise_run_id",
        )

    payload = finding.model_dump(mode="json", exclude={"sarif"})
    row = Finding(
        finding_id=finding.finding_id,
        exercise_run_id=finding.exercise_run_id,
        asset_id=finding.asset_id,
        poc_id=finding.poc.poc_id,
        title=finding.title,
        cwe=finding.cwe,
        mitre_attack_id=finding.mitre_attack_id,
        cvss_vector=finding.cvss_vector,
        cvss_score=finding.cvss_score,
        severity=severity(finding.cvss_score),
        status="open",
        detected_at=parse_utc(finding.detected_at),
        received_at=utcnow(),
        payload=payload,
        sarif=finding.sarif,
    )
    db.add(row)
    db.flush()
    risk = risk_service.apply_finding(db, row, asset, methodology_id)
    audit.record(
        db,
        principal.audit_actor,
        "finding.submitted",
        "finding",
        row.finding_id,
        details={
            "asset_id": asset.asset_id,
            "cwe": row.cwe,
            "cvss_score": row.cvss_score,
            "severity": row.severity,
            "risk_id": risk.risk_id,
            "inherent_score": risk.inherent_score,
        },
        exercise_run_id=row.exercise_run_id,
        request_id=request_id,
    )
    audit.record(
        db,
        principal.audit_actor,
        "risk.inherent_increased",
        "risk",
        risk.risk_id,
        details={
            "finding_id": row.finding_id,
            "inherent_score": risk.inherent_score,
            "rating": risk.inherent_rating,
        },
        exercise_run_id=row.exercise_run_id,
        request_id=request_id,
    )
    try:
        db.commit()
    except IntegrityError:
        # Two identical POSTs raced; the other one won. Nothing of ours was kept.
        db.rollback()
        existing = finding_repo.get(db, finding.finding_id)
        if existing is not None:
            raise _duplicate(existing) from None
        raise
    return _accepted_body(row, "accepted", True)


# ------------------------------------------------------------------ API-03R (read)

MAX_LIMIT = 500
DEFAULT_LIMIT = 100


def _list_item(f: Finding) -> dict:
    """Stored finding plus received_at, without SARIF (Standards §5)."""
    return {**f.payload, "received_at": format_utc(f.received_at, micro=True)}


def list_findings(
    db: Session,
    *,
    exercise_run_id: str | None,
    asset_id: str | None,
    since: datetime | None,
    limit: int,
) -> dict:
    rows = finding_repo.list_since(
        db, exercise_run_id=exercise_run_id, asset_id=asset_id, since=since, limit=limit
    )
    items = [_list_item(f) for f in rows]
    next_since = (
        format_utc(rows[-1].received_at, micro=True)
        if rows
        else (format_utc(since, micro=True) if since else None)
    )
    return {"items": items, "next_since": next_since, "count": len(items)}


def get_finding(db: Session, finding_id: str) -> dict:
    f = finding_repo.get(db, finding_id)
    if f is None:
        raise not_found("Unknown finding_id", "finding_id")
    return {**_list_item(f), "sarif": f.sarif, "severity": f.severity}
