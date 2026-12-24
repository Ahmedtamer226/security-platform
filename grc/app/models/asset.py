"""Enterprise asset registry: the single source of truth for asset IDs and criticality."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, CheckConstraint, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, UTCDateTime


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint("criticality_tier BETWEEN 1 AND 4", name="ck_asset_tier"),
        CheckConstraint("mtd_minutes > 0", name="ck_asset_mtd"),
        CheckConstraint("rpo_minutes >= 0", name="ck_asset_rpo"),
        CheckConstraint("status IN ('active', 'inactive')", name="ck_asset_status"),
    )

    asset_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(253), unique=True, index=True)
    ip_or_url: Mapped[str] = mapped_column(String(2048))
    asset_type: Mapped[str] = mapped_column(String(40), index=True)
    business_owner: Mapped[str] = mapped_column(String(120))
    department: Mapped[str] = mapped_column(String(120), index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    criticality_tier: Mapped[int] = mapped_column(Integer, index=True)
    mtd_minutes: Mapped[int] = mapped_column(Integer)
    rpo_minutes: Mapped[int] = mapped_column(Integer)
    applicable_standards: Mapped[list[str]] = mapped_column(JSON, default=list)
    # Other asset_ids this asset depends on. Used for SPOF modeling in Phase 2.
    depends_on: Mapped[list[str]] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(16), default="active", index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)
