"""M12 business continuity routes: BIA, DR sites, SLA, CSIRT, breach clock, AAR."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile
from fastapi.responses import FileResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.authentication import Principal, require
from app.core.exceptions import schema_error
from app.core.permissions import Perm
from app.database.session import get_db
from app.models.continuity import (
    AfterActionReview,
    BreachRule,
    BusinessImpactAnalysis,
    CsirtMember,
    SlaDocument,
)
from app.modules.approvals import service as approvals
from app.modules.continuity import aar_service, bia_service, ops_service
from app.schemas.continuity import (
    AARGenerate,
    AssignmentCreate,
    AssignmentUpdate,
    BIACreate,
    BIAUpdate,
    BreachCreate,
    BreachDetermination,
    BreachNotified,
    BreachRuleConfig,
    Lessons,
    MemberCreate,
    MemberUpdate,
    Submission,
)

router = APIRouter(prefix="/api/v1", tags=["business-continuity"])


# ------------------------------------------------------------------ BIA
@router.get("/bia")
def list_bia(
    _: Principal = Depends(require(Perm.BCM_READ)), db: Session = Depends(get_db)
) -> list[dict]:
    rows = db.scalars(select(BusinessImpactAnalysis).order_by(BusinessImpactAnalysis.process_name))
    return [bia_service.to_dict(db, b) for b in rows]


@router.post("/bia", status_code=201, summary="Create a BIA (RTO + WRT <= MTD enforced)")
def create_bia(
    body: BIACreate,
    principal: Principal = Depends(require(Perm.BCM_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    bia, _ = bia_service.create(db, principal, body.model_dump())
    return bia_service.to_dict(db, bia)


@router.get("/bia/report", summary="BIA report across processes")
def bia_report(
    _: Principal = Depends(require(Perm.BCM_READ)), db: Session = Depends(get_db)
) -> dict:
    return bia_service.report(db)


@router.get("/bia/{bia_id}", summary="BIA with its version history")
def get_bia(
    bia_id: str, _: Principal = Depends(require(Perm.BCM_READ)), db: Session = Depends(get_db)
) -> dict:
    return bia_service.to_dict(db, bia_service.get(db, bia_id), with_history=True)


@router.patch("/bia/{bia_id}", summary="Edit: new version; an approved BIA returns to draft")
def update_bia(
    bia_id: str,
    body: BIAUpdate,
    principal: Principal = Depends(require(Perm.BCM_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    changes = body.model_dump(exclude_unset=True)
    note = changes.pop("change_note")
    return bia_service.to_dict(db, bia_service.update(db, principal, bia_id, changes, note))


@router.post("/bia/{bia_id}/submit", summary="Send the BIA for CISO approval")
def submit_bia(
    request: Request,
    bia_id: str,
    body: Submission,
    principal: Principal = Depends(require(Perm.BCM_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    created = bia_service.submit(db, principal, bia_id, body.justification)
    return approvals.to_dict(db, created, request.app.state.settings)


@router.get("/bia/{bia_id}/dr-recommendation", summary="Cold / warm / hot / mirrored site")
def dr_recommendation(
    bia_id: str,
    budget: Annotated[str, Query(pattern="^(low|medium|high|very_high)$")] = "medium",
    _: Principal = Depends(require(Perm.BCM_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return bia_service.dr_recommendation(db, bia_id, budget)


# ------------------------------------------------------------------ SLA
@router.post("/bcm/sla", status_code=201, summary="Upload and scan an SLA PDF")
def upload_sla(
    request: Request,
    file: Annotated[UploadFile, File()],
    vendor: Annotated[str, Form(min_length=2, max_length=150)],
    title: Annotated[str, Form(min_length=3, max_length=300)],
    bia_id: Annotated[str | None, Form(max_length=36)] = None,
    principal: Principal = Depends(require(Perm.BCM_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    settings = request.app.state.settings
    data = file.file.read(settings.max_upload_bytes + 1)
    if len(data) > settings.max_upload_bytes:
        raise schema_error("The file is too large", "file")
    doc = ops_service.upload_sla(
        db, settings, principal, data, file.filename or "sla.pdf", vendor, title, bia_id or None
    )
    return ops_service.sla_to_dict(doc)


@router.get("/bcm/sla")
def list_sla(
    _: Principal = Depends(require(Perm.BCM_READ)), db: Session = Depends(get_db)
) -> list[dict]:
    return [
        ops_service.sla_to_dict(s)
        for s in db.scalars(select(SlaDocument).order_by(SlaDocument.uploaded_at.desc()))
    ]


@router.get("/bcm/sla/{sla_id}")
def get_sla(
    sla_id: str, _: Principal = Depends(require(Perm.BCM_READ)), db: Session = Depends(get_db)
) -> dict:
    return ops_service.sla_to_dict(ops_service.get_sla(db, sla_id))


@router.get("/bcm/sla/{sla_id}/file")
def sla_file(
    request: Request,
    sla_id: str,
    _: Principal = Depends(require(Perm.BCM_READ)),
    db: Session = Depends(get_db),
) -> FileResponse:
    doc = ops_service.get_sla(db, sla_id)
    return FileResponse(
        request.app.state.settings.uploads_dir / doc.stored_filename,
        media_type="application/pdf",
        filename=doc.original_filename,
    )


@router.post("/bcm/sla/{sla_id}/reanalyze", summary="Re-scan, optionally against a BIA")
def reanalyze_sla(
    request: Request,
    sla_id: str,
    bia_id: Annotated[str | None, Query(max_length=36)] = None,
    principal: Principal = Depends(require(Perm.BCM_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return ops_service.sla_to_dict(
        ops_service.reanalyze_sla(db, request.app.state.settings, principal, sla_id, bia_id)
    )


# ------------------------------------------------------------------ CSIRT
@router.get("/csirt/members")
def list_members(
    _: Principal = Depends(require(Perm.CSIRT_READ)), db: Session = Depends(get_db)
) -> list[dict]:
    return [
        ops_service.member_to_dict(m)
        for m in db.scalars(
            select(CsirtMember).order_by(CsirtMember.escalation_level, CsirtMember.role)
        )
    ]


@router.post("/csirt/members", status_code=201)
def create_member(
    body: MemberCreate,
    principal: Principal = Depends(require(Perm.CSIRT_MANAGE)),
    db: Session = Depends(get_db),
) -> dict:
    return ops_service.member_to_dict(ops_service.create_member(db, principal, body.model_dump()))


@router.patch("/csirt/members/{member_id}")
def update_member(
    member_id: str,
    body: MemberUpdate,
    principal: Principal = Depends(require(Perm.CSIRT_MANAGE)),
    db: Session = Depends(get_db),
) -> dict:
    return ops_service.member_to_dict(
        ops_service.update_member(db, principal, member_id, body.model_dump(exclude_unset=True))
    )


@router.get("/csirt/escalation-matrix")
def escalation_matrix(_: Principal = Depends(require(Perm.CSIRT_READ))) -> list[dict]:
    return ops_service.ESCALATION_MATRIX


@router.post("/csirt/assignments", status_code=201)
def assign(
    body: AssignmentCreate,
    principal: Principal = Depends(require(Perm.CSIRT_MANAGE)),
    db: Session = Depends(get_db),
) -> dict:
    a = ops_service.assign(db, principal, body.model_dump())
    return ops_service.assignment_to_dict(a, db.get(CsirtMember, a.member_id))


@router.patch(
    "/csirt/assignments/{assignment_id}",
    summary="Update response status (the assigned member or a manager)",
)
def update_assignment(
    assignment_id: str,
    body: AssignmentUpdate,
    principal: Principal = Depends(require(Perm.CSIRT_RESPOND)),
    db: Session = Depends(get_db),
) -> dict:
    a = ops_service.update_assignment(
        db, principal, assignment_id, body.response_status, body.note, body.escalation_level
    )
    return ops_service.assignment_to_dict(a, db.get(CsirtMember, a.member_id))


@router.get("/csirt/incidents/{incident_id}", summary="Response board for one incident")
def incident_board(
    incident_id: str,
    _: Principal = Depends(require(Perm.CSIRT_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return ops_service.incident_board(db, incident_id)


# ------------------------------------------------------------------ breach notification
@router.get("/breach-rules")
def list_rules(
    _: Principal = Depends(require(Perm.BREACH_READ)), db: Session = Depends(get_db)
) -> list[dict]:
    return [ops_service.rule_to_dict(r) for r in db.scalars(select(BreachRule))]


@router.put(
    "/breach-rules/{regulation}", summary="CISO configures a deadline rule from indexed legal text"
)
def configure_rule(
    regulation: str,
    body: BreachRuleConfig,
    principal: Principal = Depends(require(Perm.APPROVAL_DECIDE)),
    db: Session = Depends(get_db),
) -> dict:
    if regulation not in ("GDPR", "EG-PDPL"):
        raise schema_error("regulation must be GDPR or EG-PDPL", "regulation")
    return ops_service.rule_to_dict(
        ops_service.configure_rule(db, principal, regulation, body.model_dump())
    )


@router.get("/breaches", summary="Breaches with live countdowns")
def list_breaches(
    status: Annotated[str | None, Query(max_length=24)] = None,
    _: Principal = Depends(require(Perm.BREACH_READ)),
    db: Session = Depends(get_db),
) -> list[dict]:
    return [ops_service.breach_to_dict(b) for b in ops_service.list_breaches(db, status)]


@router.post("/breaches", status_code=201, summary="Record a breach; the deadline is computed")
def create_breach(
    body: BreachCreate,
    principal: Principal = Depends(require(Perm.BREACH_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    breach, message = ops_service.create_breach(db, principal, body.model_dump())
    return {**ops_service.breach_to_dict(breach), "message": message}


@router.get("/breaches/{breach_id}")
def get_breach(
    breach_id: str, _: Principal = Depends(require(Perm.BREACH_READ)), db: Session = Depends(get_db)
) -> dict:
    return ops_service.breach_to_dict(ops_service.get_breach(db, breach_id))


@router.post(
    "/breaches/{breach_id}/notified",
    summary="Record that a person notified the authority (never automatic)",
)
def mark_notified(
    breach_id: str,
    body: BreachNotified,
    principal: Principal = Depends(require(Perm.BREACH_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return ops_service.breach_to_dict(
        ops_service.mark_notified(
            db, principal, breach_id, body.notified_at, body.authority_reference
        )
    )


@router.post(
    "/breaches/{breach_id}/not-required",
    summary="CISO determination that no notification is required",
)
def not_required(
    breach_id: str,
    body: BreachDetermination,
    principal: Principal = Depends(require(Perm.APPROVAL_DECIDE)),
    db: Session = Depends(get_db),
) -> dict:
    return ops_service.breach_to_dict(
        ops_service.determine_not_required(db, principal, breach_id, body.rationale)
    )


# ------------------------------------------------------------------ AAR
@router.get("/aar")
def list_aar(
    exercise_run_id: Annotated[str | None, Query(max_length=36)] = None,
    _: Principal = Depends(require(Perm.AAR_READ)),
    db: Session = Depends(get_db),
) -> list[dict]:
    stmt = select(AfterActionReview)
    if exercise_run_id:
        stmt = stmt.where(AfterActionReview.exercise_run_id == exercise_run_id)
    rows = db.scalars(stmt.order_by(AfterActionReview.generated_at.desc()))
    return [aar_service.to_dict(r) for r in rows]


@router.post("/aar", status_code=201, summary="Generate a new AAR version for an ended exercise")
def generate_aar(
    request: Request,
    body: AARGenerate,
    principal: Principal = Depends(require(Perm.AAR_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return aar_service.to_dict(
        aar_service.generate(
            db, request.app.state.settings, principal.audit_actor, body.exercise_run_id
        )
    )


@router.get("/aar/{aar_id}")
def get_aar(
    aar_id: str, _: Principal = Depends(require(Perm.AAR_READ)), db: Session = Depends(get_db)
) -> dict:
    return aar_service.to_dict(aar_service.get(db, aar_id))


@router.put("/aar/{aar_id}/lessons", summary="Human-written lessons learned")
def set_lessons(
    aar_id: str,
    body: Lessons,
    principal: Principal = Depends(require(Perm.AAR_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return aar_service.to_dict(aar_service.set_lessons(db, principal, aar_id, body.lessons_learned))


@router.post("/aar/{aar_id}/submit", summary="Request CISO sign-off")
def submit_aar(
    request: Request,
    aar_id: str,
    body: Submission,
    principal: Principal = Depends(require(Perm.AAR_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    created = aar_service.submit(db, principal, aar_id, body.justification)
    return approvals.to_dict(db, created, request.app.state.settings)


@router.get("/aar/{aar_id}/pdf", summary="Export as PDF (marked DRAFT until signed off)")
def aar_pdf(
    aar_id: str, _: Principal = Depends(require(Perm.AAR_READ)), db: Session = Depends(get_db)
) -> Response:
    review = aar_service.get(db, aar_id)
    return Response(
        aar_service.render_pdf(db, review),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="aar-v{review.version}-{aar_id[:8]}.pdf"'
        },
    )
