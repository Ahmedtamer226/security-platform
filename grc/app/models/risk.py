"""Risk register and its change history.

RiskItem: one risk scenario per verified finding (asset + threat + vulnerability).
RiskEvent: every change with before/after values. The unique constraint on
(risk_id, source_type, source_id) is the database-level guard against applying the same
finding or containment twice.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, UTCDateTime


class RiskItem(Base):
    __tablename__ = "risk_items"

    risk_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("assets.asset_id"), index=True)
    finding_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("findings.finding_id"), unique=True, nullable=True
    )
    exercise_run_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    title: Mapped[str] = mapped_column(String(200))  # threat
    vulnerability: Mapped[str] = mapped_column(String(200))  # e.g. CWE-79
    stride: Mapped[list[str]] = mapped_column(JSON, default=list)
    methodology: Mapped[str] = mapped_column(String(40))
    risk_owner: Mapped[str] = mapped_column(String(120))
    existing_controls: Mapped[list[str]] = mapped_column(JSON, default=list)
    inherent_likelihood: Mapped[int] = mapped_column(Integer)
    inherent_impact: Mapped[int] = mapped_column(Integer)
    inherent_score: Mapped[int] = mapped_column(Integer)
    inherent_rating: Mapped[str] = mapped_column(String(10))
    residual_likelihood: Mapped[int] = mapped_column(Integer)
    residual_impact: Mapped[int] = mapped_column(Integer)
    residual_score: Mapped[int] = mapped_column(Integer)
    residual_rating: Mapped[str] = mapped_column(String(10), index=True)
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    treatment_status: Mapped[str] = mapped_column(String(24), default="untreated")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_assessed_at: Mapped[datetime] = mapped_column(UTCDateTime)


class RiskEvent(Base):
    __tablename__ = "risk_events"
    __table_args__ = (
        UniqueConstraint("risk_id", "source_type", "source_id", name="uq_risk_event_source"),
    )

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    risk_id: Mapped[str] = mapped_column(String(36), ForeignKey("risk_items.risk_id"), index=True)
    asset_id: Mapped[str] = mapped_column(String(36), index=True)
    source_type: Mapped[str] = mapped_column(String(16))  # finding | incident
    source_id: Mapped[str] = mapped_column(String(36))
    inherent_before: Mapped[int | None] = mapped_column(Integer, nullable=True)
    inherent_after: Mapped[int] = mapped_column(Integer)
    residual_before: Mapped[int | None] = mapped_column(Integer, nullable=True)
    residual_after: Mapped[int] = mapped_column(Integer)
    # Sum of open residual scores on the asset, before and after: the "posture" change.
    asset_exposure_before: Mapped[int] = mapped_column(Integer)
    asset_exposure_after: Mapped[int] = mapped_column(Integer)
    rationale: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
