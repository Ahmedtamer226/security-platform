"""Verified findings received from Red through API-03. Stored unchanged."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Float, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, UTCDateTime


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (Index("ix_findings_exercise_received", "exercise_run_id", "received_at"),)

    # Primary key on finding_id is what makes API-03 idempotent under concurrent retries.
    finding_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    exercise_run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("exercises.exercise_run_id"), index=True
    )
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("assets.asset_id"), index=True)
    poc_id: Mapped[str] = mapped_column(String(36), index=True)
    title: Mapped[str] = mapped_column(String(200))
    cwe: Mapped[str] = mapped_column(String(12))
    mitre_attack_id: Mapped[str] = mapped_column(String(12))
    cvss_vector: Mapped[str] = mapped_column(String(64))
    cvss_score: Mapped[float] = mapped_column(Float)
    severity: Mapped[str] = mapped_column(String(10), index=True)  # derived by GRC
    status: Mapped[str] = mapped_column(String(16), default="open")
    detected_at: Mapped[datetime] = mapped_column(UTCDateTime)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    # The full request body without SARIF, exactly as received.
    payload: Mapped[dict] = mapped_column(JSON)
    sarif: Mapped[dict] = mapped_column(JSON)
