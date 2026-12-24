"""BIA records: create, edit (versioned), CISO approval, report, DR recommendation."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import audit
from app.core.authentication import Principal
from app.core.exceptions import APIError, not_found, schema_error
from app.models.asset import Asset
from app.models.continuity import BIAVersion, BusinessImpactAnalysis
from app.models.treatment import ApprovalRequest
from app.modules.approvals import service as approvals
from app.modules.continuity import bia_rules
from app.schemas.common import format_utc, utcnow

FIELDS = (
    "process_name",
    "description",
    "process_owner",
    "asset_ids",
    "mtd_minutes",
    "rto_minutes",
    "wrt_minutes",
    "rpo_minutes",
    "impact_ratings",
)


def _assets(db: Session, asset_ids: list[str]) -> list[Asset]:
    assets = []
    for n, asset_id in enumerate(asset_ids):
        asset = db.get(Asset, asset_id)
        if asset is None:
            raise schema_error("Unknown asset", f"/asset_ids/{n}")
        assets.append(asset)
    return assets


def _validate(db: Session, data: dict) -> tuple[str, list[str]]:
    errors = bia_rules.bia_errors(
        data["mtd_minutes"], data["rto_minutes"], data["wrt_minutes"], data["rpo_minutes"]
    )
    if errors:
        raise schema_error(errors[0][1], errors[0][0])
    try:
        impact = bia_rules.impact_class(data["impact_ratings"])
    except ValueError as exc:
        raise schema_error(str(exc), "/impact_ratings") from exc
    assets = _assets(db, data["asset_ids"])
    warnings = bia_rules.asset_warnings(
        data["mtd_minutes"],
        data["rpo_minutes"],
        [
            {"hostname": a.hostname, "mtd_minutes": a.mtd_minutes, "rpo_minutes": a.rpo_minutes}
            for a in assets
        ],
    )
    return impact, warnings


def snapshot(db: Session, bia_id: str) -> dict:
    bia = db.get(BusinessImpactAnalysis, bia_id)
    if bia is None:
        return {"missing": True}
    return {
        "bia_id": bia.bia_id,
        "version": bia.version,
        **{f: getattr(bia, f) for f in FIELDS},
        "impact_class": bia.impact_class,
    }


def to_dict(db: Session, bia: BusinessImpactAnalysis, with_history: bool = False) -> dict:
    assets = [db.get(Asset, a) for a in bia.asset_ids]
    out = {
        "bia_id": bia.bia_id,
        **{f: getattr(bia, f) for f in FIELDS},
        "impact_class": bia.impact_class,
        "status": bia.status,
        "version": bia.version,
        "approval_request_id": bia.approval_request_id,
        "invariant": {
            "rule": "RTO + WRT <= MTD",
            "rto_plus_wrt": bia.rto_minutes + bia.wrt_minutes,
            "mtd": bia.mtd_minutes,
            "margin_minutes": bia.mtd_minutes - bia.rto_minutes - bia.wrt_minutes,
        },
        "warnings": bia_rules.asset_warnings(
            bia.mtd_minutes,
            bia.rpo_minutes,
            [
                {"hostname": a.hostname, "mtd_minutes": a.mtd_minutes, "rpo_minutes": a.rpo_minutes}
                for a in assets
                if a
            ],
        ),
        "created_by": bia.created_by,
        "created_at": format_utc(bia.created_at),
        "updated_at": format_utc(bia.updated_at),
    }
    if with_history:
        out["history"] = [
            {
                "version": v.version,
                "changed_by": v.changed_by,
                "change_note": v.change_note,
                "at": format_utc(v.created_at),
                "snapshot": v.snapshot,
            }
            for v in db.scalars(
                select(BIAVersion)
                .where(BIAVersion.bia_id == bia.bia_id)
                .order_by(BIAVersion.version)
            )
        ]
    return out


def get(db: Session, bia_id: str) -> BusinessImpactAnalysis:
    bia = db.get(BusinessImpactAnalysis, bia_id)
    if bia is None:
        raise not_found("Unknown bia_id", "bia_id")
    return bia


def _version(db: Session, bia: BusinessImpactAnalysis, actor: str, note: str) -> None:
    db.add(
        BIAVersion(
            bia_id=bia.bia_id,
            version=bia.version,
            snapshot=snapshot(db, bia.bia_id),
            changed_by=actor,
            change_note=note,
            created_at=utcnow(),
        )
    )


def create(db: Session, principal: Principal, data: dict) -> tuple[BusinessImpactAnalysis, list]:
    impact, warnings = _validate(db, data)
    now = utcnow()
    bia = BusinessImpactAnalysis(
        bia_id=str(uuid.uuid4()),
        impact_class=impact,
        status="draft",
        version=1,
        created_by=principal.actor,
        created_at=now,
        updated_at=now,
        **data,
    )
    db.add(bia)
    db.flush()
    _version(db, bia, principal.actor, "Created")
    audit.record(
        db,
        principal.audit_actor,
        "bia.created",
        "bia",
        bia.bia_id,
        details={
            "process": bia.process_name,
            "mtd": bia.mtd_minutes,
            "rto": bia.rto_minutes,
            "wrt": bia.wrt_minutes,
            "rpo": bia.rpo_minutes,
        },
    )
    db.commit()
    return bia, warnings


def update(
    db: Session, principal: Principal, bia_id: str, changes: dict, note: str
) -> BusinessImpactAnalysis:
    bia = get(db, bia_id)
    if bia.status == "pending_ciso_approval":
        raise APIError(409, "conflict", "Withdraw the pending approval before editing")
    merged = {f: changes.get(f, getattr(bia, f)) for f in FIELDS}
    impact, _ = _validate(db, merged)
    for key, value in merged.items():
        setattr(bia, key, value)
    bia.impact_class = impact
    bia.version += 1
    bia.status = "draft"  # an approved BIA that changes must be approved again
    bia.approval_request_id = None
    bia.updated_at = utcnow()
    _version(db, bia, principal.actor, note)
    audit.record(
        db,
        principal.audit_actor,
        "bia.updated",
        "bia",
        bia_id,
        details={"version": bia.version, "changes": changes, "note": note},
    )
    db.commit()
    return bia


def submit(db: Session, principal: Principal, bia_id: str, justification: str) -> ApprovalRequest:
    bia = get(db, bia_id)
    if bia.status not in ("draft", "rejected"):
        raise APIError(409, "conflict", f"A {bia.status} BIA cannot be submitted")
    request = approvals.submit(
        db,
        principal,
        request_type="bia_approval",
        subject_id=bia_id,
        title=f"BIA: {bia.process_name}"[:200],
        justification=justification,
        snapshot=snapshot(db, bia_id),
    )
    bia.status = "pending_ciso_approval"
    bia.approval_request_id = request.request_id
    db.commit()
    return request


def _apply(db: Session, request: ApprovalRequest, approved: bool, actor: str) -> None:
    bia = db.get(BusinessImpactAnalysis, request.subject_id)
    bia.status = "approved" if approved else "rejected"
    bia.updated_at = utcnow()


def _withdrawn(db: Session, request: ApprovalRequest) -> None:
    db.get(BusinessImpactAnalysis, request.subject_id).status = "draft"


HANDLER = approvals.Handler(snapshot, _apply, _withdrawn)


def report(db: Session) -> dict:
    rows = list(
        db.scalars(select(BusinessImpactAnalysis).order_by(BusinessImpactAnalysis.process_name))
    )
    by_class = {c: 0 for c in ("critical", "high", "medium", "low")}
    for r in rows:
        by_class[r.impact_class] += 1
    return {
        "processes": [
            {
                "bia_id": r.bia_id,
                "process_name": r.process_name,
                "impact_class": r.impact_class,
                "status": r.status,
                "mtd_minutes": r.mtd_minutes,
                "rto_minutes": r.rto_minutes,
                "wrt_minutes": r.wrt_minutes,
                "rpo_minutes": r.rpo_minutes,
                "margin_minutes": r.mtd_minutes - r.rto_minutes - r.wrt_minutes,
                "asset_ids": r.asset_ids,
            }
            for r in rows
        ],
        "by_impact_class": by_class,
        "approved": sum(r.status == "approved" for r in rows),
        "total": len(rows),
    }


def dr_recommendation(db: Session, bia_id: str, budget: str) -> dict:
    bia = get(db, bia_id)
    tiers = [a.criticality_tier for a in _assets(db, bia.asset_ids)]
    try:
        result = bia_rules.recommend_site(
            bia.rto_minutes,
            bia.rpo_minutes,
            bia.mtd_minutes,
            bia.impact_class,
            min(tiers) if tiers else None,
            budget,
        )
    except ValueError as exc:
        raise schema_error(str(exc), "budget") from exc
    return {"bia_id": bia_id, "process_name": bia.process_name, **result}
