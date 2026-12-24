"""Asset queries. All filtering uses bound parameters (no string-built SQL)."""

from __future__ import annotations

from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session

from app.models.asset import Asset


def get(db: Session, asset_id: str) -> Asset | None:
    return db.get(Asset, asset_id)


def get_by_hostname(db: Session, hostname: str) -> Asset | None:
    return db.scalar(select(Asset).where(Asset.hostname == hostname))


def active_profiles(db: Session, asset_id: str | None = None) -> list[Asset]:
    stmt = select(Asset).where(Asset.status == "active")
    if asset_id is not None:
        stmt = stmt.where(Asset.asset_id == asset_id)
    return list(db.scalars(stmt.order_by(Asset.criticality_tier, Asset.hostname)))


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def search(
    db: Session,
    *,
    q: str | None,
    tier: int | None,
    department: str | None,
    standard: str | None,
    status: str | None,
    limit: int,
    offset: int,
) -> tuple[list[Asset], int]:
    stmt: Select = select(Asset)
    if q:
        pattern = f"%{_escape_like(q.lower())}%"
        stmt = stmt.where(
            or_(
                func.lower(Asset.hostname).like(pattern, escape="\\"),
                func.lower(Asset.description).like(pattern, escape="\\"),
                func.lower(Asset.business_owner).like(pattern, escape="\\"),
            )
        )
    if tier is not None:
        stmt = stmt.where(Asset.criticality_tier == tier)
    if department:
        stmt = stmt.where(func.lower(Asset.department) == department.lower())
    if status:
        stmt = stmt.where(Asset.status == status)
    rows = list(db.scalars(stmt.order_by(Asset.criticality_tier, Asset.hostname)))
    if standard:
        # JSON-array containment differs between SQLite and PostgreSQL; the registry holds
        # tens of assets, so filtering in Python keeps this portable.
        rows = [a for a in rows if standard in (a.applicable_standards or [])]
    return rows[offset : offset + limit], len(rows)
