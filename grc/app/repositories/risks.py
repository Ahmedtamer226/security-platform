from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.risk import RiskEvent, RiskItem


def open_for_asset(
    db: Session, asset_id: str, exercise_run_id: str | None = None
) -> list[RiskItem]:
    stmt = select(RiskItem).where(RiskItem.asset_id == asset_id, RiskItem.status == "open")
    if exercise_run_id is not None:
        stmt = stmt.where(RiskItem.exercise_run_id == exercise_run_id)
    return list(db.scalars(stmt.order_by(RiskItem.created_at)))


def for_findings(db: Session, finding_ids: list[str]) -> list[RiskItem]:
    if not finding_ids:
        return []
    return list(db.scalars(select(RiskItem).where(RiskItem.finding_id.in_(finding_ids))))


def asset_exposure(db: Session, asset_id: str) -> int:
    """Sum of residual scores of open risks on an asset (0 when none)."""
    total = db.scalar(
        select(func.coalesce(func.sum(RiskItem.residual_score), 0)).where(
            RiskItem.asset_id == asset_id, RiskItem.status == "open"
        )
    )
    return int(total or 0)


def event_exists(db: Session, risk_id: str, source_type: str, source_id: str) -> bool:
    return (
        db.scalar(
            select(func.count())
            .select_from(RiskEvent)
            .where(
                RiskEvent.risk_id == risk_id,
                RiskEvent.source_type == source_type,
                RiskEvent.source_id == source_id,
            )
        )
        > 0
    )


def list_items(
    db: Session,
    *,
    asset_id: str | None,
    rating: str | None,
    status: str | None,
    limit: int,
    offset: int,
) -> tuple[list[RiskItem], int]:
    stmt = select(RiskItem)
    if asset_id:
        stmt = stmt.where(RiskItem.asset_id == asset_id)
    if rating:
        stmt = stmt.where(RiskItem.residual_rating == rating)
    if status:
        stmt = stmt.where(RiskItem.status == status)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(RiskItem.residual_score.desc(), RiskItem.created_at)
        .limit(limit)
        .offset(offset)
    )
    return list(rows), int(total)


def history(db: Session, risk_id: str) -> list[RiskEvent]:
    return list(
        db.scalars(
            select(RiskEvent).where(RiskEvent.risk_id == risk_id).order_by(RiskEvent.created_at)
        )
    )
