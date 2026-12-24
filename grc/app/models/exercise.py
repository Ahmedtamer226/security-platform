"""Exercises. GRC is the sole creator of exercise_run_id; at most one is active."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import CheckConstraint, Index, String, text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, UTCDateTime


class Exercise(Base):
    __tablename__ = "exercises"
    __table_args__ = (
        CheckConstraint("status IN ('active', 'ended')", name="ck_exercise_status"),
        # Database-level guarantee of "only one active exercise", even under races.
        Index(
            "uq_exercise_one_active",
            "status",
            unique=True,
            sqlite_where=text("status = 'active'"),
            postgresql_where=text("status = 'active'"),
        ),
    )

    exercise_run_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    status: Mapped[str] = mapped_column(String(16), default="active")
    started_at: Mapped[datetime] = mapped_column(UTCDateTime)
    ended_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    started_by: Mapped[str] = mapped_column(String(120))
    ended_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    # not_requested -> pending (set on end). The AAR generator (Phase 6) moves it on.
    aar_status: Mapped[str] = mapped_column(String(24), default="not_requested")
