"""SLA documents, CSIRT members and assignments, breach notifications."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core import audit
from app.core.authentication import Principal
from app.core.exceptions import APIError, not_found, schema_error
from app.core.permissions import Perm, has_permission
from app.models.asset import Asset
from app.models.continuity import (
    BreachNotification,
    BreachRule,
    BusinessImpactAnalysis,
    CsirtMember,
    IncidentAssignment,
    SlaDocument,
)
from app.models.incident import Incident
from app.models.regulatory import RegulatoryChunk
from app.modules.continuity import breach_rules, sla_scan
from app.modules.regulatory_rag import extraction
from app.modules.regulatory_rag.pdf_security import PdfRejected, validate_pdf
from app.schemas.common import format_utc, parse_utc, utcnow


# ------------------------------------------------------------------ SLA
def _bia_terms(db: Session, bia_id: str | None) -> dict | None:
    if not bia_id:
        return None
    bia = db.get(BusinessImpactAnalysis, bia_id)
    if bia is None:
        raise schema_error("Unknown bia_id", "bia_id")
    return {
        "rto_minutes": bia.rto_minutes,
        "rpo_minutes": bia.rpo_minutes,
        "mtd_minutes": bia.mtd_minutes,
    }


def sla_to_dict(s: SlaDocument) -> dict:
    return {
        "sla_id": s.sla_id,
        "vendor": s.vendor,
        "title": s.title,
        "original_filename": s.original_filename,
        "sha256": s.sha256,
        "page_count": s.page_count,
        "bia_id": s.bia_id,
        "analysis": s.analysis,
        "uploaded_by": s.uploaded_by,
        "uploaded_at": format_utc(s.uploaded_at),
        "file_url": f"/api/v1/bcm/sla/{s.sla_id}/file",
    }


def upload_sla(
    db: Session,
    settings: Settings,
    principal: Principal,
    data: bytes,
    filename: str,
    vendor: str,
    title: str,
    bia_id: str | None,
) -> SlaDocument:
    try:
        pdf = validate_pdf(data, settings.max_upload_bytes)
    except PdfRejected as exc:
        raise schema_error(str(exc), "file") from exc
    bia = _bia_terms(db, bia_id)
    pages = extraction.extract_pages(pdf.data)
    if not any(p.text for p in pages):
        raise schema_error("No text layer found (scanned PDF?). OCR is not supported.", "file")
    stored = f"sla-{uuid.uuid4()}.pdf"
    settings.uploads_dir.mkdir(parents=True, exist_ok=True)
    (settings.uploads_dir / stored).write_bytes(pdf.data)
    doc = SlaDocument(
        sla_id=str(uuid.uuid4()),
        vendor=vendor,
        title=title,
        original_filename=Path(filename).name[:255] or "sla.pdf",
        stored_filename=stored,
        sha256=pdf.sha256,
        page_count=pdf.page_count,
        bia_id=bia_id,
        analysis=sla_scan.scan([(p.page_number, p.text) for p in pages], bia),
        uploaded_by=principal.actor,
        uploaded_at=utcnow(),
    )
    db.add(doc)
    audit.record(
        db,
        principal.audit_actor,
        "sla.uploaded",
        "sla",
        doc.sla_id,
        details={"vendor": vendor, "sha256": pdf.sha256, "flags": doc.analysis["summary"]["flags"]},
    )
    db.commit()
    return doc


def get_sla(db: Session, sla_id: str) -> SlaDocument:
    doc = db.get(SlaDocument, sla_id)
    if doc is None:
        raise not_found("Unknown sla_id", "sla_id")
    return doc


def reanalyze_sla(
    db: Session, settings: Settings, principal: Principal, sla_id: str, bia_id: str | None
) -> SlaDocument:
    doc = get_sla(db, sla_id)
    bia = _bia_terms(db, bia_id)
    pages = extraction.extract_pages((settings.uploads_dir / doc.stored_filename).read_bytes())
    doc.analysis = sla_scan.scan([(p.page_number, p.text) for p in pages], bia)
    doc.bia_id = bia_id
    audit.record(
        db, principal.audit_actor, "sla.reanalyzed", "sla", sla_id, details={"bia_id": bia_id}
    )
    db.commit()
    return doc


# ------------------------------------------------------------------ CSIRT
ROLES = (
    "incident_commander",
    "lead_analyst",
    "analyst",
    "forensics",
    "communications",
    "legal",
    "it_operations",
    "management",
)
RESPONSE_STATUSES = (
    "assigned",
    "acknowledged",
    "investigating",
    "containing",
    "recovering",
    "closed",
)
ESCALATION_MATRIX = [
    {
        "level": 1,
        "name": "Analyst",
        "when": "Tier 3-4 assets; no personal data involved",
        "roles": ["analyst", "lead_analyst"],
    },
    {
        "level": 2,
        "name": "Lead / Incident commander",
        "when": "Tier 2 assets, containment awaiting approval, or an SLA target at risk",
        "roles": ["incident_commander", "lead_analyst", "it_operations"],
    },
    {
        "level": 3,
        "name": "Management, legal and communications",
        "when": "Tier 1 assets or a possible personal-data breach (notification clock)",
        "roles": ["management", "legal", "communications", "incident_commander"],
    },
]


def member_to_dict(m: CsirtMember) -> dict:
    return {
        "member_id": m.member_id,
        "display_name": m.display_name,
        "username": m.username,
        "role": m.role,
        "responsibilities": m.responsibilities,
        "escalation_level": m.escalation_level,
        "contact": m.contact,
        "active": m.active,
        "created_at": format_utc(m.created_at),
    }


def create_member(db: Session, principal: Principal | None, data: dict) -> CsirtMember:
    member = CsirtMember(
        member_id=data.pop("member_id", None) or str(uuid.uuid4()),
        created_at=utcnow(),
        active=True,
        **data,
    )
    db.add(member)
    actor = principal.audit_actor if principal else audit.Actor("system", "system")
    audit.record(
        db,
        actor,
        "csirt.member_added",
        "csirt_member",
        member.member_id,
        details={"role": member.role, "level": member.escalation_level},
    )
    db.commit()
    return member


def update_member(db: Session, principal: Principal, member_id: str, changes: dict) -> CsirtMember:
    member = db.get(CsirtMember, member_id)
    if member is None:
        raise not_found("Unknown member_id", "member_id")
    for key, value in changes.items():
        setattr(member, key, value)
    audit.record(
        db,
        principal.audit_actor,
        "csirt.member_updated",
        "csirt_member",
        member_id,
        details=changes,
    )
    db.commit()
    return member


def load_members_fixture(db: Session, fixtures_dir: Path) -> int:
    if db.scalar(select(CsirtMember).limit(1)) is not None:
        return 0
    path = fixtures_dir / "grc" / "csirt.json"
    if not path.exists():
        return 0
    members = json.loads(path.read_text(encoding="utf-8"))["members"]
    for m in members:
        create_member(db, None, dict(m))
    return len(members)


def suggested_level(asset: Asset | None, personal_data_breach: bool) -> int:
    if personal_data_breach or (asset and asset.criticality_tier == 1):
        return 3
    if asset and asset.criticality_tier == 2:
        return 2
    return 1


def assignment_to_dict(a: IncidentAssignment, member: CsirtMember | None) -> dict:
    return {
        "assignment_id": a.assignment_id,
        "incident_id": a.incident_id,
        "member_id": a.member_id,
        "member_name": member.display_name if member else None,
        "role_in_incident": a.role_in_incident,
        "response_status": a.response_status,
        "escalation_level": a.escalation_level,
        "notes": a.notes,
        "assigned_by": a.assigned_by,
        "created_at": format_utc(a.created_at),
        "updated_at": format_utc(a.updated_at),
    }


def _has_breach(db: Session, incident_id: str) -> bool:
    return (
        db.scalar(
            select(BreachNotification).where(
                BreachNotification.incident_id == incident_id,
                BreachNotification.personal_data_involved.is_(True),
            )
        )
        is not None
    )


def assign(db: Session, principal: Principal, data: dict) -> IncidentAssignment:
    incident = db.get(Incident, data["incident_id"])
    if incident is None:
        raise not_found("Unknown incident_id", "/incident_id")
    member = db.get(CsirtMember, data["member_id"])
    if member is None or not member.active:
        raise not_found("Unknown or inactive member_id", "/member_id")
    exists = db.scalar(
        select(IncidentAssignment).where(
            IncidentAssignment.incident_id == incident.incident_id,
            IncidentAssignment.member_id == member.member_id,
        )
    )
    if exists is not None:
        raise APIError(409, "duplicate", "This member is already assigned to the incident")
    level = data.get("escalation_level") or suggested_level(
        db.get(Asset, incident.asset_id), _has_breach(db, incident.incident_id)
    )
    now = utcnow()
    a = IncidentAssignment(
        assignment_id=str(uuid.uuid4()),
        incident_id=incident.incident_id,
        member_id=member.member_id,
        role_in_incident=data.get("role_in_incident") or member.role,
        response_status="assigned",
        escalation_level=level,
        notes=[],
        assigned_by=principal.actor,
        created_at=now,
        updated_at=now,
    )
    db.add(a)
    audit.record(
        db,
        principal.audit_actor,
        "csirt.assigned",
        "incident",
        incident.incident_id,
        details={"member_id": member.member_id, "level": level},
    )
    db.commit()
    return a


def update_assignment(
    db: Session,
    principal: Principal,
    assignment_id: str,
    status: str | None,
    note: str | None,
    escalation_level: int | None,
) -> IncidentAssignment:
    a = db.get(IncidentAssignment, assignment_id)
    if a is None:
        raise not_found("Unknown assignment_id", "assignment_id")
    member = db.get(CsirtMember, a.member_id)
    is_manager = has_permission(principal.role, Perm.CSIRT_MANAGE)
    is_self = (
        member is not None and member.username and principal.actor == f"user:{member.username}"
    )
    if not (is_manager or is_self):
        raise APIError(
            403,
            "forbidden",
            "Only the assigned member or a CSIRT manager can update this assignment",
        )
    if escalation_level is not None and not is_manager:
        raise APIError(403, "forbidden", "Only a CSIRT manager can change the escalation level")
    before = {"status": a.response_status, "level": a.escalation_level}
    if status:
        a.response_status = status
    if escalation_level is not None:
        a.escalation_level = escalation_level
    if note:
        a.notes = [*a.notes, {"at": format_utc(utcnow()), "by": principal.actor, "text": note}]
    a.updated_at = utcnow()
    audit.record(
        db,
        principal.audit_actor,
        "csirt.assignment_updated",
        "incident",
        a.incident_id,
        details={
            "before": before,
            "after": {"status": a.response_status, "level": a.escalation_level},
        },
    )
    db.commit()
    return a


def incident_board(db: Session, incident_id: str) -> dict:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise not_found("Unknown incident_id", "incident_id")
    asset = db.get(Asset, incident.asset_id)
    assignments = list(
        db.scalars(select(IncidentAssignment).where(IncidentAssignment.incident_id == incident_id))
    )
    level = suggested_level(asset, _has_breach(db, incident_id))
    covered = {a.role_in_incident for a in assignments}
    needed = next(e for e in ESCALATION_MATRIX if e["level"] == level)["roles"]
    return {
        "incident_id": incident_id,
        "asset_id": incident.asset_id,
        "asset_tier": asset.criticality_tier if asset else None,
        "containment_status": incident.containment_status,
        "suggested_escalation_level": level,
        "roles_needed": needed,
        "roles_missing": [r for r in needed if r not in covered],
        "assignments": [
            assignment_to_dict(a, db.get(CsirtMember, a.member_id)) for a in assignments
        ],
    }


# ------------------------------------------------------------------ breach notification
def seed_breach_rules(db: Session) -> None:
    if db.get(BreachRule, "GDPR") is None:
        db.add(
            BreachRule(
                **breach_rules.GDPR_RULE,
                citation_chunk_id=None,
                source="built_in",
                configured_by="system",
                configured_at=utcnow(),
            )
        )
        db.commit()


def rule_to_dict(r: BreachRule) -> dict:
    return {
        "regulation": r.regulation,
        "deadline_hours": r.deadline_hours,
        "authority": r.authority,
        "trigger": r.trigger,
        "citation": r.citation,
        "citation_chunk_id": r.citation_chunk_id,
        "source": r.source,
        "configured_by": r.configured_by,
        "configured_at": format_utc(r.configured_at),
    }


def _rule_dict(rule: BreachRule | None) -> dict | None:
    return rule_to_dict(rule) if rule else None


def configure_rule(db: Session, principal: Principal, regulation: str, data: dict) -> BreachRule:
    chunk = db.get(RegulatoryChunk, data["citation_chunk_id"])
    if chunk is None:
        raise schema_error(
            "citation_chunk_id must point to indexed text of the law", "/citation_chunk_id"
        )
    if chunk.framework_id != regulation:
        raise schema_error("The cited chunk belongs to another framework", "/citation_chunk_id")
    rule = db.get(BreachRule, regulation)
    if rule is None:
        rule = BreachRule(regulation=regulation)
        db.add(rule)
    for key, value in data.items():
        setattr(rule, key, value)
    rule.source = "admin"
    rule.configured_by = principal.actor
    rule.configured_at = utcnow()
    db.flush()
    # breaches waiting for this rule get their deadline now
    for b in db.scalars(
        select(BreachNotification).where(
            BreachNotification.regulation == regulation,
            BreachNotification.status == "deadline_unconfigured",
        )
    ):
        _apply_assessment(b, rule_to_dict(rule))
    audit.record(
        db,
        principal.audit_actor,
        "breach.rule_configured",
        "breach_rule",
        regulation,
        details={
            "deadline_hours": rule.deadline_hours,
            "citation": rule.citation,
            "chunk_id": rule.citation_chunk_id,
        },
    )
    db.commit()
    return rule


def _apply_assessment(b: BreachNotification, rule: dict | None) -> dict:
    result = breach_rules.assess(
        rule, b.regulation, b.personal_data_involved, b.risk_to_individuals, b.aware_at
    )
    b.status = result["status"]
    b.deadline_at = result["deadline_at"] or result.get("provisional_deadline_at")
    b.deadline_hours = result["deadline_hours"] or (
        rule["deadline_hours"] if rule and b.deadline_at else None
    )
    b.legal_citation = result["legal_citation"]
    b.updated_at = utcnow()
    return result


def breach_to_dict(b: BreachNotification) -> dict:
    now = utcnow()
    clock = breach_rules.countdown(b.deadline_at, now, b.status, b.notified_at)
    return {
        "breach_id": b.breach_id,
        "incident_id": b.incident_id,
        "title": b.title,
        "jurisdiction": b.jurisdiction,
        "regulation": b.regulation,
        "discovered_at": format_utc(b.discovered_at),
        "aware_at": format_utc(b.aware_at),
        "personal_data_involved": b.personal_data_involved,
        "risk_to_individuals": b.risk_to_individuals,
        "deadline_hours": b.deadline_hours,
        "deadline_at": format_utc(b.deadline_at) if b.deadline_at else None,
        "deadline_is_provisional": b.status == "assessment" and b.deadline_at is not None,
        **clock,
        "status": b.status,
        "legal_citation": b.legal_citation,
        "responsible": b.responsible,
        "notified_at": format_utc(b.notified_at) if b.notified_at else None,
        "notified_by": b.notified_by,
        "authority_reference": b.authority_reference,
        "determination_rationale": b.determination_rationale,
        "determined_by": b.determined_by,
        "server_time": format_utc(now),
        "note": "GRC never submits notifications. Notify the authority through its official "
        "channel, then record it here.",
    }


def create_breach(db: Session, principal: Principal, data: dict) -> tuple[BreachNotification, str]:
    discovered, aware = parse_utc(data["discovered_at"]), parse_utc(data["aware_at"])
    now = utcnow()
    if aware < discovered:
        raise schema_error("aware_at cannot be before discovered_at", "/aware_at")
    if aware > now + timedelta(minutes=5) or discovered > now + timedelta(minutes=5):
        raise schema_error("Times cannot be in the future", "/aware_at")
    if data.get("incident_id") and db.get(Incident, data["incident_id"]) is None:
        raise not_found("Unknown incident_id", "/incident_id")
    b = BreachNotification(
        breach_id=str(uuid.uuid4()),
        incident_id=data.get("incident_id"),
        title=data["title"],
        jurisdiction=data["jurisdiction"],
        regulation=data["regulation"],
        discovered_at=discovered,
        aware_at=aware,
        personal_data_involved=data["personal_data_involved"],
        risk_to_individuals=data["risk_to_individuals"],
        responsible=data["responsible"],
        status="assessment",
        created_by=principal.actor,
        created_at=now,
        updated_at=now,
    )
    result = _apply_assessment(b, _rule_dict(db.get(BreachRule, data["regulation"])))
    db.add(b)
    audit.record(
        db,
        principal.audit_actor,
        "breach.recorded",
        "breach",
        b.breach_id,
        details={
            "regulation": b.regulation,
            "status": b.status,
            "deadline_at": format_utc(b.deadline_at) if b.deadline_at else None,
        },
    )
    db.commit()
    return b, result["message"]


def get_breach(db: Session, breach_id: str) -> BreachNotification:
    b = db.get(BreachNotification, breach_id)
    if b is None:
        raise not_found("Unknown breach_id", "breach_id")
    return b


def mark_notified(
    db: Session, principal: Principal, breach_id: str, notified_at: str, reference: str
) -> BreachNotification:
    b = get_breach(db, breach_id)
    if b.status in ("notified", "not_required"):
        raise APIError(409, "conflict", f"Breach is already {b.status}")
    at = parse_utc(notified_at)
    if at < b.aware_at or at > utcnow() + timedelta(minutes=5):
        raise schema_error("notified_at must be between awareness and now", "/notified_at")
    b.status, b.notified_at, b.notified_by, b.authority_reference = (
        "notified",
        at,
        principal.actor,
        reference,
    )
    b.updated_at = utcnow()
    audit.record(
        db,
        principal.audit_actor,
        "breach.notified",
        "breach",
        breach_id,
        details={
            "notified_at": notified_at,
            "reference": reference,
            "on_time": b.deadline_at is None or at <= b.deadline_at,
        },
    )
    db.commit()
    return b


def determine_not_required(
    db: Session, principal: Principal, breach_id: str, rationale: str
) -> BreachNotification:
    if principal.kind != "human":
        raise APIError(403, "forbidden", "Only a human CISO can make this determination")
    b = get_breach(db, breach_id)
    if b.status in ("notified", "not_required"):
        raise APIError(409, "conflict", f"Breach is already {b.status}")
    if b.status != "assessment":
        raise APIError(
            409,
            "conflict",
            "Only a breach under assessment (no personal data, or "
            "risk recorded as unlikely) can be determined not notifiable. The "
            "recorded facts require notification or a configured rule.",
        )
    b.status, b.determination_rationale, b.determined_by = (
        "not_required",
        rationale,
        principal.actor,
    )
    b.updated_at = utcnow()
    audit.record(
        db,
        principal.audit_actor,
        "breach.not_required",
        "breach",
        breach_id,
        details={"rationale": rationale},
    )
    db.commit()
    return b


def list_breaches(db: Session, status: str | None) -> list[BreachNotification]:
    stmt = select(BreachNotification)
    if status:
        stmt = stmt.where(BreachNotification.status == status)
    return list(db.scalars(stmt.order_by(BreachNotification.aware_at.desc())))
