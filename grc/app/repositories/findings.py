from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.finding import Finding


def get(db: Session, finding_id: str) -> Finding | None:
    return db.get(Finding, finding_id)


def list_since(
    db: Session,
    *,
    exercise_run_id: str | None,
    asset_id: str | None,
    since: datetime | None,
    limit: int,
) -> list[Finding]:
    """Oldest first; `since` is exclusive so `next_since` can be passed straight back."""
    stmt = select(Finding)
    if exercise_run_id:
        stmt = stmt.where(Finding.exercise_run_id == exercise_run_id)
    if asset_id:
        stmt = stmt.where(Finding.asset_id == asset_id)
    if since is not None:
        stmt = stmt.where(Finding.received_at > since)
    stmt = stmt.order_by(Finding.received_at, Finding.finding_id).limit(limit)
    return list(db.scalars(stmt))


def for_asset(db: Session, asset_id: str) -> list[Finding]:
    return list(
        db.scalars(
            select(Finding).where(Finding.asset_id == asset_id).order_by(Finding.received_at)
        )
    )
