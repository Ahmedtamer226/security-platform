"""After-Action Review: generate from evidence, human lessons, CISO sign-off, PDF export."""

from __future__ import annotations

import io
import json
import logging
import uuid
from pathlib import Path
from xml.sax.saxutils import escape

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.core import audit
from app.core.authentication import Principal
from app.core.exceptions import APIError, not_found
from app.models.asset import Asset
from app.models.continuity import AfterActionReview
from app.models.exercise import Exercise
from app.models.finding import Finding
from app.models.incident import Incident
from app.models.risk import RiskItem
from app.models.treatment import ApprovalRequest
from app.modules.approvals import service as approvals
from app.modules.approvals import signing
from app.modules.continuity import aar
from app.schemas.common import format_utc, utcnow

log = logging.getLogger("grc.aar")


def load_sla_targets(fixtures_dir: Path) -> dict:
    path = fixtures_dir / "grc" / "sla_targets.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _evidence(db: Session, settings: Settings, exercise: Exercise) -> dict:
    incidents = list(
        db.scalars(select(Incident).where(Incident.exercise_run_id == exercise.exercise_run_id))
    )
    findings = list(
        db.scalars(select(Finding).where(Finding.exercise_run_id == exercise.exercise_run_id))
    )
    asset_ids = {i.asset_id for i in incidents} | {f.asset_id for f in findings}
    assets = {a: db.get(Asset, a) for a in asset_ids}
    risks = (
        list(db.scalars(select(RiskItem).where(RiskItem.asset_id.in_(sorted(asset_ids)))))
        if asset_ids
        else []
    )
    return aar.build(
        exercise={
            "exercise_run_id": exercise.exercise_run_id,
            "name": exercise.name,
            "started_at": format_utc(exercise.started_at),
            "ended_at": format_utc(exercise.ended_at) if exercise.ended_at else None,
            "status": exercise.status,
        },
        incidents=[{**i.payload, "revision": i.revision} for i in incidents],
        findings=[
            {
                "finding_id": f.finding_id,
                "title": f.title,
                "cwe": f.cwe,
                "severity": f.severity,
                "asset_id": f.asset_id,
                "poc_id": f.poc_id,
                "detected_at": format_utc(f.detected_at),
            }
            for f in findings
        ],
        assets={
            a: {"hostname": x.hostname, "criticality_tier": x.criticality_tier}
            for a, x in assets.items()
            if x
        },
        risks=[
            {
                "risk_id": r.risk_id,
                "asset_id": r.asset_id,
                "title": r.title,
                "residual_score": r.residual_score,
                "residual_rating": r.residual_rating,
                "status": r.status,
                "finding_id": r.finding_id,
            }
            for r in risks
        ],
        sla_targets=load_sla_targets(settings.fixtures_dir),
    )


def generate(
    db: Session, settings: Settings, actor: audit.Actor, exercise_run_id: str
) -> AfterActionReview:
    exercise = db.get(Exercise, exercise_run_id)
    if exercise is None:
        raise not_found("Unknown exercise_run_id", "/exercise_run_id")
    if exercise.status != "ended":
        raise APIError(409, "conflict", "The AAR is generated after the exercise ends")
    pending = db.scalar(
        select(AfterActionReview).where(
            AfterActionReview.exercise_run_id == exercise_run_id,
            AfterActionReview.status == "pending_ciso_approval",
        )
    )
    if pending is not None:
        raise APIError(
            409,
            "conflict",
            "An AAR version is awaiting CISO sign-off; withdraw it before regenerating",
        )
    version = (
        db.scalar(
            select(func.max(AfterActionReview.version)).where(
                AfterActionReview.exercise_run_id == exercise_run_id
            )
        )
        or 0
    ) + 1
    previous = db.scalar(
        select(AfterActionReview).where(
            AfterActionReview.exercise_run_id == exercise_run_id,
            AfterActionReview.version == version - 1,
        )
    )
    now = utcnow()
    review = AfterActionReview(
        aar_id=str(uuid.uuid4()),
        exercise_run_id=exercise_run_id,
        version=version,
        content=_evidence(db, settings, exercise),
        lessons_learned=list(previous.lessons_learned) if previous else [],
        status="draft",
        generated_by=actor.name,
        generated_at=now,
        updated_at=now,
    )
    db.add(review)
    exercise.aar_status = "draft"
    audit.record(
        db,
        actor,
        "aar.generated",
        "aar",
        review.aar_id,
        exercise_run_id=exercise_run_id,
        details={"version": version, "recommendations": len(review.content["recommendations"])},
    )
    db.commit()
    return review


def generate_after_exercise_end(
    session_factory: sessionmaker[Session],
    settings: Settings,
    exercise_run_id: str,
    actor: audit.Actor,
) -> None:
    """Hook called when an exercise ends. A failure leaves aar_status 'pending' for a retry."""
    with session_factory() as db:
        try:
            generate(db, settings, actor, exercise_run_id)
        except Exception:  # noqa: BLE001 - must never break ending the exercise
            db.rollback()
            log.exception(
                "AAR generation failed",
                extra={"event": "aar.generation_failed", "exercise_run_id": exercise_run_id},
            )


def get(db: Session, aar_id: str) -> AfterActionReview:
    review = db.get(AfterActionReview, aar_id)
    if review is None:
        raise not_found("Unknown aar_id", "aar_id")
    return review


def snapshot(db: Session, aar_id: str) -> dict:
    review = db.get(AfterActionReview, aar_id)
    if review is None:
        return {"missing": True}
    return {
        "aar_id": aar_id,
        "version": review.version,
        "content_sha256": signing.content_hash(review.content),
        "lessons_learned": review.lessons_learned,
    }


def to_dict(review: AfterActionReview) -> dict:
    return {
        "aar_id": review.aar_id,
        "exercise_run_id": review.exercise_run_id,
        "version": review.version,
        "status": review.status,
        "approval_request_id": review.approval_request_id,
        "lessons_learned": review.lessons_learned,
        "content": review.content,
        "generated_by": review.generated_by,
        "generated_at": format_utc(review.generated_at),
        "updated_at": format_utc(review.updated_at),
        "pdf_url": f"/api/v1/aar/{review.aar_id}/pdf",
    }


def set_lessons(
    db: Session, principal: Principal, aar_id: str, lessons: list[str]
) -> AfterActionReview:
    review = get(db, aar_id)
    if review.status == "pending_ciso_approval":
        raise APIError(409, "conflict", "Withdraw the sign-off request before editing")
    review.lessons_learned = lessons
    if review.status in ("approved", "rejected"):
        review.status = "draft"  # a signed review that changes needs a new sign-off
        review.approval_request_id = None
        db.get(Exercise, review.exercise_run_id).aar_status = "draft"
    review.updated_at = utcnow()
    audit.record(
        db,
        principal.audit_actor,
        "aar.lessons_updated",
        "aar",
        aar_id,
        details={"count": len(lessons)},
    )
    db.commit()
    return review


def submit(db: Session, principal: Principal, aar_id: str, justification: str) -> ApprovalRequest:
    review = get(db, aar_id)
    if review.status not in ("draft", "rejected"):
        raise APIError(409, "conflict", f"A {review.status} AAR cannot be submitted")
    if not review.lessons_learned:
        raise APIError(
            422, "schema_invalid", "Add the lessons learned before sign-off", "/lessons_learned"
        )
    request = approvals.submit(
        db,
        principal,
        request_type="aar_signoff",
        subject_id=aar_id,
        title=f"AAR v{review.version} for exercise {review.exercise_run_id[:8]}",
        justification=justification,
        snapshot=snapshot(db, aar_id),
    )
    review.status = "pending_ciso_approval"
    review.approval_request_id = request.request_id
    db.get(Exercise, review.exercise_run_id).aar_status = "pending_ciso_approval"
    db.commit()
    return request


def _apply(db: Session, request: ApprovalRequest, approved: bool, actor: str) -> None:
    review = db.get(AfterActionReview, request.subject_id)
    review.status = "approved" if approved else "rejected"
    review.updated_at = utcnow()
    db.get(Exercise, review.exercise_run_id).aar_status = "signed_off" if approved else "draft"


def _withdrawn(db: Session, request: ApprovalRequest) -> None:
    review = db.get(AfterActionReview, request.subject_id)
    review.status = "draft"
    db.get(Exercise, review.exercise_run_id).aar_status = "draft"


HANDLER = approvals.Handler(snapshot, _apply, _withdrawn)


# ------------------------------------------------------------------ PDF
def _fmt_seconds(value: int | float | None) -> str:
    if value is None:
        return "-"
    value = int(value)
    return f"{value // 3600}h {value % 3600 // 60}m {value % 60}s"


def render_pdf(db: Session, review: AfterActionReview) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    c = review.content
    styles = getSampleStyleSheet()
    body = styles["BodyText"]

    def p(text: object) -> Paragraph:
        return Paragraph(escape(str(text)), body)

    def table(rows: list[list], widths: list[float] | None = None) -> Table:
        t = Table([[p(cell) for cell in row] for row in rows], colWidths=widths, repeatRows=1)
        t.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8eef5")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        return t

    request = (
        db.get(ApprovalRequest, review.approval_request_id) if review.approval_request_id else None
    )
    signed = review.status == "approved" and request is not None
    story = [Paragraph(escape(f"After-Action Review - {c['exercise']['name']}"), styles["Title"])]
    status_line = (
        (
            f"Signed off by {request.decided_by} at {format_utc(request.decided_at)}. "
            f"Signature ({request.signature_alg}): {request.signature}"
        )
        if signed
        else f"DRAFT - NOT SIGNED OFF (status: {review.status})"
    )
    story += [
        p(f"Exercise {c['exercise']['exercise_run_id']} - version {review.version}"),
        p(status_line),
        Spacer(1, 4 * mm),
    ]
    s = c["summary"]
    story += [
        Paragraph("Summary", styles["Heading2"]),
        table(
            [
                [
                    "Incidents",
                    "Findings",
                    "Affected assets",
                    "Contained",
                    "Resolved",
                    "SLA breaches",
                ],
                [
                    s["incidents"],
                    s["findings"],
                    s["affected_assets"],
                    s["contained"],
                    s["resolved"],
                    s["sla_breaches"],
                ],
            ]
        ),
    ]
    m = c["metrics"]
    met = c["sla_performance"]["met"]
    story += [
        Paragraph("Response metrics vs SLA", styles["Heading2"]),
        table(
            [["Metric", "Mean", "Median", "Max", "Met SLA"]]
            + [
                [
                    name.upper().replace("_SEC", ""),
                    _fmt_seconds(m[name]["mean"]),
                    _fmt_seconds(m[name]["median"]),
                    _fmt_seconds(m[name]["max"]),
                    f"{met[name]['met']}/{met[name]['measured']}",
                ]
                for name in aar.METRICS
            ]
        ),
    ]
    story += [
        Paragraph("Timeline", styles["Heading2"]),
        table(
            [["Time (UTC)", "Event", "Detail"]]
            + [[e["at"], e["kind"], e["detail"]] for e in c["timeline"]],
            [45 * mm, 25 * mm, 100 * mm],
        ),
    ]
    if c["findings"]:
        story += [
            Paragraph("Findings", styles["Heading2"]),
            table(
                [["Finding", "CWE", "Severity", "Detected by Blue"]]
                + [
                    [f["title"], f["cwe"], f["severity"], "yes" if f["detected_by_blue"] else "NO"]
                    for f in c["findings"]
                ]
            ),
        ]
    ce = c["containment_effectiveness"]
    story += [
        Paragraph("Containment effectiveness", styles["Heading2"]),
        p(
            f"Executed {ce['executed']}, failed {ce['failed']}, rolled back "
            f"{ce['rolled_back']}, pending approval {ce['pending_approval']}. Retests "
            f"verified patched: {ce['retests_verified_patched']}/{ce['retests']}."
        ),
    ]
    if c["remaining_risks"]:
        story += [
            Paragraph("Remaining risks", styles["Heading2"]),
            table(
                [["Risk", "Residual", "Rating"]]
                + [
                    [r["title"], r["residual_score"], r["residual_rating"]]
                    for r in c["remaining_risks"]
                ]
            ),
        ]
    story += [Paragraph("Recommendations (from evidence)", styles["Heading2"])]
    story += [
        p(
            f"{r['id']}. {r['text']} [evidence: "
            f"{', '.join(e['type'] + ' ' + str(e['id'])[:8] for e in r['evidence'])}]"
        )
        for r in c["recommendations"]
    ] or [p("None.")]
    story += [Paragraph("Lessons learned", styles["Heading2"])]
    story += [p(f"- {lesson}") for lesson in review.lessons_learned] or [p("Not recorded.")]
    story += [Spacer(1, 4 * mm), p(c["method"])]

    buffer = io.BytesIO()
    SimpleDocTemplate(
        buffer, pagesize=A4, title="After-Action Review", leftMargin=18 * mm, rightMargin=18 * mm
    ).build(story)
    return buffer.getvalue()
