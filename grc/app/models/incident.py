"""Incidents from Blue through API-04, with every accepted revision kept."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, UTCDateTime


class Incident(Base):
    """Latest accepted revision of an incident."""

    __tablename__ = "incidents"

    incident_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    exercise_run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("exercises.exercise_run_id"), index=True
    )
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("assets.asset_id"), index=True)
    revision: Mapped[int] = mapped_column(Integer)
    containment_action: Mapped[str] = mapped_column(String(20))
    containment_status: Mapped[str] = mapped_column(String(20), index=True)
    # Residual risk is lowered once only: on the first revision with status 'executed'.
    residual_applied: Mapped[bool] = mapped_column(Boolean, default=False)
    residual_applied_revision: Mapped[int | None] = mapped_column(Integer, nullable=True)
    payload: Mapped[dict] = mapped_column(JSON)
    first_received_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)


class IncidentRevision(Base):
    """Append-only history: one row per accepted revision (needed for the AAR timeline)."""

    __tablename__ = "incident_revisions"
    __table_args__ = (UniqueConstraint("incident_id", "revision", name="uq_incident_revision"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.incident_id"), index=True
    )
    revision: Mapped[int] = mapped_column(Integer)
    payload: Mapped[dict] = mapped_column(JSON)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime)
