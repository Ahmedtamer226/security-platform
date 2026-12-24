"""CISO approval workflow shared by risk acceptance, policy exceptions, BIA and AAR.

Rules (SRS M11-03):
- A request is created as PENDING_CISO_APPROVAL and stays there until a human with
  approvals:decide decides it, or the requester withdraws it. No other code path, and
  no LLM, can change the status.
- The decider re-enters their password (step-up), cannot decide their own request, and
  must give a rationale. The decision record is signed (see signing.py).
- If the subject changed after submission (risk re-scored, BIA edited, AAR regenerated)
  the decision is refused: the CISO must approve what they actually looked at.
- Every action is appended to approval_events and to the audit log.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.core import audit
from app.core.authentication import Principal
from app.core.exceptions import APIError, not_found
from app.core.security import verify_password
from app.models.treatment import ApprovalEvent, ApprovalRequest
from app.models.user import User
from app.modules.approvals import signing
from app.schemas.common import format_utc, utcnow

PENDING = "PENDING_CISO_APPROVAL"
APPROVED = "APPROVED"
REJECTED = "REJECTED"
WITHDRAWN = "WITHDRAWN"
SUBJECT_TYPES = {
    "risk_acceptance": "risk",
    "policy_exception": "policy",
    "bia_approval": "bia",
    "aar_signoff": "aar",
}


def _event(db: Session, request_id: str, action: str, actor: str, note: str | None) -> None:
    db.add(
        ApprovalEvent(
            request_id=request_id, action=action, actor=actor, note=note, created_at=utcnow()
        )
    )


def submit(
    db: Session,
    principal: Principal,
    *,
    request_type: str,
    subject_id: str,
    title: str,
    justification: str,
    snapshot: dict,
    treatment_id: str | None = None,
    valid_until: str | None = None,
) -> ApprovalRequest:
    """Create a pending request. The caller commits."""
    subject_type = SUBJECT_TYPES[request_type]
    open_request = db.scalar(
        select(ApprovalRequest).where(
            ApprovalRequest.request_type == request_type,
            ApprovalRequest.subject_id == subject_id,
            ApprovalRequest.status == PENDING,
        )
    )
    if open_request is not None:
        raise APIError(409, "conflict", "A pending approval request already exists for this item")
    request = ApprovalRequest(
        request_id=str(uuid.uuid4()),
        request_type=request_type,
        subject_type=subject_type,
        subject_id=subject_id,
        treatment_id=treatment_id,
        title=title,
        justification=justification,
        subject_snapshot=snapshot,
        valid_until=valid_until,
        status=PENDING,
        requested_by=principal.actor,
        requested_at=utcnow(),
    )
    db.add(request)
    db.flush()
    _event(db, request.request_id, "submitted", principal.actor, justification)
    audit.record(
        db,
        principal.audit_actor,
        "approval.submitted",
        "approval",
        request.request_id,
        details={"type": request_type, "subject_id": subject_id},
    )
    return request


def get(db: Session, request_id: str) -> ApprovalRequest:
    request = db.get(ApprovalRequest, request_id)
    if request is None:
        raise not_found("Unknown request_id", "request_id")
    return request


def _check_password(db: Session, principal: Principal, password: str) -> None:
    user = db.get(User, principal.user_id) if principal.user_id else None
    if user is None or not user.is_active or not verify_password(password, user.password_hash):
        # Recorded in its own transaction so the failure survives the error response.
        audit.record_now(
            sessionmaker(bind=db.get_bind()),
            principal.audit_actor,
            "approval.password_check_failed",
            "approval",
            outcome="failure",
        )
        raise APIError(403, "forbidden", "Password confirmation failed", "/password")


def decide(
    db: Session,
    settings: Settings,
    principal: Principal,
    request_id: str,
    decision: str,
    rationale: str,
    password: str,
) -> ApprovalRequest:
    if principal.kind != "human":
        raise APIError(403, "forbidden", "Only a human CISO can decide approval requests")
    request = get(db, request_id)
    if request.status != PENDING:
        raise APIError(409, "conflict", f"Request is already {request.status}")
    if request.requested_by == principal.actor:
        raise APIError(409, "conflict", "You cannot decide a request you submitted")
    _check_password(db, principal, password)

    handler = _handlers()[request.request_type]
    current = handler.snapshot(db, request.subject_id)
    if signing.content_hash(current) != signing.content_hash(request.subject_snapshot):
        raise APIError(
            409,
            "conflict",
            "The item changed after it was submitted. Withdraw "
            "and resubmit so the decision covers the current version.",
        )

    now = utcnow()
    status = APPROVED if decision == "approve" else REJECTED
    payload = {
        "request_id": request.request_id,
        "request_type": request.request_type,
        "subject_type": request.subject_type,
        "subject_id": request.subject_id,
        "subject_sha256": signing.content_hash(request.subject_snapshot),
        "decision": status,
        "rationale": rationale,
        "decided_by": principal.actor,
        "decided_at": format_utc(now),
    }
    request.status = status
    request.decided_by = principal.actor
    request.decided_at = now
    request.decision_rationale = rationale
    request.signed_payload = payload
    request.signature = signing.sign(settings.signing_key, payload)
    request.signature_alg = signing.ALGORITHM
    handler.apply(db, request, approved=status == APPROVED, actor=principal.actor)
    _event(db, request_id, status.lower(), principal.actor, rationale)
    audit.record(
        db,
        principal.audit_actor,
        f"approval.{status.lower()}",
        "approval",
        request_id,
        details={
            "type": request.request_type,
            "subject_id": request.subject_id,
            "rationale": rationale,
            "signature": request.signature,
        },
    )
    db.commit()
    return request


def withdraw(db: Session, principal: Principal, request_id: str, note: str) -> ApprovalRequest:
    request = get(db, request_id)
    if request.status != PENDING:
        raise APIError(409, "conflict", f"Request is already {request.status}")
    if request.requested_by != principal.actor:
        raise APIError(403, "forbidden", "Only the requester can withdraw a request")
    request.status = WITHDRAWN
    _handlers()[request.request_type].withdrawn(db, request)
    _event(db, request_id, "withdrawn", principal.actor, note)
    audit.record(
        db,
        principal.audit_actor,
        "approval.withdrawn",
        "approval",
        request_id,
        details={"note": note},
    )
    db.commit()
    return request


def verify(settings: Settings, request: ApprovalRequest) -> bool:
    if not request.signature or not request.signed_payload:
        return False
    return signing.verify(settings.signing_key, request.signed_payload, request.signature)


def to_dict(
    db: Session,
    request: ApprovalRequest,
    settings: Settings | None = None,
    with_events: bool = False,
) -> dict:
    out = {
        "request_id": request.request_id,
        "request_type": request.request_type,
        "subject_type": request.subject_type,
        "subject_id": request.subject_id,
        "treatment_id": request.treatment_id,
        "title": request.title,
        "justification": request.justification,
        "subject_snapshot": request.subject_snapshot,
        "valid_until": request.valid_until,
        "status": request.status,
        "requested_by": request.requested_by,
        "requested_at": format_utc(request.requested_at),
        "decided_by": request.decided_by,
        "decided_at": format_utc(request.decided_at) if request.decided_at else None,
        "decision_rationale": request.decision_rationale,
        "signature": request.signature,
        "signature_alg": request.signature_alg,
    }
    if settings is not None:
        out["signature_valid"] = verify(settings, request) if request.signature else None
    if with_events:
        out["history"] = [
            {"action": e.action, "actor": e.actor, "note": e.note, "at": format_utc(e.created_at)}
            for e in db.scalars(
                select(ApprovalEvent)
                .where(ApprovalEvent.request_id == request.request_id)
                .order_by(ApprovalEvent.event_id)
            )
        ]
    return out


def list_requests(db: Session, status: str | None, request_type: str | None) -> list:
    stmt = select(ApprovalRequest)
    if status:
        stmt = stmt.where(ApprovalRequest.status == status)
    if request_type:
        stmt = stmt.where(ApprovalRequest.request_type == request_type)
    return list(db.scalars(stmt.order_by(ApprovalRequest.requested_at.desc())))


# ---------------------------------------------------------------- subject handlers
class Handler:
    """How one request type snapshots its subject and applies the decision."""

    def __init__(self, snapshot: Callable, apply: Callable, withdrawn: Callable) -> None:
        self.snapshot = snapshot
        self.apply = apply
        self.withdrawn = withdrawn


def _handlers() -> dict[str, Handler]:
    # Imported here to avoid import cycles: the subject modules import this module.
    from app.modules.continuity import aar_service, bia_service
    from app.modules.treatment import service as treatment_service

    return {
        "risk_acceptance": treatment_service.ACCEPTANCE_HANDLER,
        "policy_exception": treatment_service.EXCEPTION_HANDLER,
        "bia_approval": bia_service.HANDLER,
        "aar_signoff": aar_service.HANDLER,
    }
