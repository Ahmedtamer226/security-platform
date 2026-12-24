"""M01 asset registry: CRUD, search, API-01 profiles, fixture loading."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import audit
from app.core.authentication import Principal
from app.core.exceptions import APIError, not_found, schema_error
from app.models.asset import Asset
from app.models.incident import Incident
from app.modules.risk_engine.service import risk_to_dict
from app.repositories import assets as asset_repo
from app.repositories import findings as finding_repo
from app.repositories import risks as risk_repo
from app.schemas.asset import AssetCreate, AssetOut, AssetProfile, AssetUpdate
from app.schemas.common import format_utc, utcnow

FIXTURE_RELATIVE_PATH = Path("grc") / "assets.json"


def to_profile(asset: Asset) -> AssetProfile:
    return AssetProfile(
        asset_id=asset.asset_id,
        hostname=asset.hostname,
        ip_or_url=asset.ip_or_url,
        criticality_tier=asset.criticality_tier,
        mtd_minutes=asset.mtd_minutes,
        rpo_minutes=asset.rpo_minutes,
        applicable_standards=list(asset.applicable_standards or []),
    )


def to_out(asset: Asset) -> AssetOut:
    return AssetOut(
        asset_id=asset.asset_id,
        hostname=asset.hostname,
        ip_or_url=asset.ip_or_url,
        asset_type=asset.asset_type,
        business_owner=asset.business_owner,
        department=asset.department,
        description=asset.description,
        criticality_tier=asset.criticality_tier,
        mtd_minutes=asset.mtd_minutes,
        rpo_minutes=asset.rpo_minutes,
        applicable_standards=list(asset.applicable_standards or []),
        depends_on=list(asset.depends_on or []),
        status=asset.status,
        created_at=format_utc(asset.created_at),
        updated_at=format_utc(asset.updated_at),
    )


def get_profiles(db: Session, asset_id: str | None) -> list[AssetProfile]:
    rows = asset_repo.active_profiles(db, asset_id)
    if asset_id is not None and not rows:
        raise not_found("Unknown asset_id", "asset_id")
    return [to_profile(a) for a in rows]


def get_or_404(db: Session, asset_id: str) -> Asset:
    asset = asset_repo.get(db, asset_id)
    if asset is None:
        raise not_found("Unknown asset_id", "/asset_id")
    return asset


def _check_dependencies(db: Session, asset_id: str, depends_on: list[str]) -> None:
    for index, dep in enumerate(depends_on):
        if dep == asset_id:
            raise schema_error("An asset cannot depend on itself", f"/depends_on/{index}")
        if asset_repo.get(db, dep) is None:
            raise schema_error("depends_on references an unknown asset", f"/depends_on/{index}")


def _new_asset(data: AssetCreate) -> Asset:
    now = utcnow()
    return Asset(
        asset_id=data.asset_id or str(uuid.uuid4()),
        hostname=data.hostname,
        ip_or_url=data.ip_or_url,
        asset_type=data.asset_type,
        business_owner=data.business_owner,
        department=data.department,
        description=data.description,
        criticality_tier=data.criticality_tier,
        mtd_minutes=data.mtd_minutes,
        rpo_minutes=data.rpo_minutes,
        applicable_standards=list(data.applicable_standards),
        depends_on=list(data.depends_on),
        status="active",
        created_at=now,
        updated_at=now,
    )


def create(db: Session, principal: Principal, data: AssetCreate) -> Asset:
    if data.asset_id and asset_repo.get(db, data.asset_id):
        raise APIError(409, "duplicate", "asset_id already exists", "/asset_id")
    if asset_repo.get_by_hostname(db, data.hostname):
        raise APIError(409, "duplicate", "hostname already registered", "/hostname")
    asset = _new_asset(data)
    _check_dependencies(db, asset.asset_id, asset.depends_on)
    db.add(asset)
    audit.record(
        db,
        principal.audit_actor,
        "asset.created",
        "asset",
        asset.asset_id,
        details={"hostname": asset.hostname, "tier": asset.criticality_tier},
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise APIError(409, "duplicate", "Asset already exists", None) from exc
    return asset


def update(db: Session, principal: Principal, asset_id: str, data: AssetUpdate) -> Asset:
    asset = get_or_404(db, asset_id)
    changes = data.model_dump(exclude_unset=True)
    if "hostname" in changes and changes["hostname"] != asset.hostname:
        if asset_repo.get_by_hostname(db, changes["hostname"]):
            raise APIError(409, "duplicate", "hostname already registered", "/hostname")
    if "depends_on" in changes:
        _check_dependencies(db, asset_id, changes["depends_on"])
    before = {k: getattr(asset, k) for k in changes}
    for key, value in changes.items():
        setattr(asset, key, list(value) if isinstance(value, list) else value)
    asset.updated_at = utcnow()
    audit.record(
        db,
        principal.audit_actor,
        "asset.updated",
        "asset",
        asset_id,
        details={"before": before, "after": changes},
    )
    db.commit()
    return asset


def deactivate(db: Session, principal: Principal, asset_id: str) -> Asset:
    """Soft delete: findings, incidents and risks keep referencing the asset."""
    asset = get_or_404(db, asset_id)
    if asset.status != "inactive":
        asset.status = "inactive"
        asset.updated_at = utcnow()
        audit.record(db, principal.audit_actor, "asset.deactivated", "asset", asset_id)
        db.commit()
    return asset


def risk_profile(db: Session, asset_id: str) -> dict:
    asset = get_or_404(db, asset_id)
    open_risks = risk_repo.open_for_asset(db, asset_id)
    return {
        "asset": to_out(asset).model_dump(),
        "open_risk_count": len(open_risks),
        "exposure": sum(r.residual_score for r in open_risks),
        "inherent_total": sum(r.inherent_score for r in open_risks),
        "max_residual": max((r.residual_score for r in open_risks), default=0),
        "risks": [risk_to_dict(r) for r in open_risks],
    }


def activity(db: Session, asset_id: str) -> dict:
    get_or_404(db, asset_id)
    findings = finding_repo.for_asset(db, asset_id)
    incidents = (
        db.query(Incident)
        .filter(Incident.asset_id == asset_id)
        .order_by(Incident.first_received_at)
        .all()
    )
    return {
        "asset_id": asset_id,
        "findings": [
            {
                "finding_id": f.finding_id,
                "exercise_run_id": f.exercise_run_id,
                "title": f.title,
                "cwe": f.cwe,
                "cvss_score": f.cvss_score,
                "severity": f.severity,
                "received_at": format_utc(f.received_at, micro=True),
            }
            for f in findings
        ],
        "incidents": [
            {
                "incident_id": i.incident_id,
                "exercise_run_id": i.exercise_run_id,
                "revision": i.revision,
                "containment_action": i.containment_action,
                "containment_status": i.containment_status,
                "updated_at": format_utc(i.updated_at, micro=True),
            }
            for i in incidents
        ],
    }


def load_fixture(db: Session, fixtures_dir: Path) -> int:
    """Load assets.json into an EMPTY registry. Returns the number of assets created."""
    if db.query(Asset).count() > 0:
        return 0
    path = fixtures_dir / FIXTURE_RELATIVE_PATH
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = [AssetCreate.model_validate(item) for item in raw["assets"]]
    # Insert without dependencies first, then set them, so order in the file is irrelevant.
    rows = [_new_asset(item.model_copy(update={"depends_on": []})) for item in items]
    db.add_all(rows)
    db.flush()
    for row, item in zip(rows, items, strict=True):
        _check_dependencies(db, row.asset_id, item.depends_on)
        row.depends_on = list(item.depends_on)
    audit.record(
        db,
        audit.Actor("system", "system"),
        "asset.fixture_loaded",
        "asset",
        details={"count": len(rows), "file": str(FIXTURE_RELATIVE_PATH)},
    )
    db.commit()
    return len(rows)
