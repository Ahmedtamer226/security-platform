"""AI model governance registry for the Red and Blue (and GRC) models (ISO 42001 / PDPL)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, UTCDateTime


class AIModel(Base):
    __tablename__ = "ai_models"

    model_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    version: Mapped[str] = mapped_column(String(64))
    team: Mapped[str] = mapped_column(String(8))  # red | blue | grc
    purpose: Mapped[str] = mapped_column(Text)
    owner: Mapped[str] = mapped_column(String(120))
    input_data_categories: Mapped[list] = mapped_column(JSON, default=list)
    data_retention: Mapped[str] = mapped_column(String(300))
    processing_location: Mapped[str] = mapped_column(String(200))
    risks: Mapped[list] = mapped_column(JSON, default=list)
    prompt_injection_controls: Mapped[list] = mapped_column(JSON, default=list)
    security_controls: Mapped[list] = mapped_column(JSON, default=list)
    evaluation_results: Mapped[list] = mapped_column(JSON, default=list)
    # M08-04: what the model may do on its own, how input data is kept minimal, and the
    # PDPL/GDPR position: [{regulation, status, note}]
    autonomy_privilege_limits: Mapped[list] = mapped_column(JSON, default=list)
    data_minimisation: Mapped[str] = mapped_column(Text, default="")
    privacy_compliance: Mapped[list] = mapped_column(JSON, default=list)
    # [{framework_id, reference, note}] references are typed by the reviewer, or point to
    # indexed chunk ids; GRC never invents clause numbers.
    applicable_requirements: Mapped[list] = mapped_column(JSON, default=list)
    approval_status: Mapped[str] = mapped_column(
        String(16)
    )  # pending_review|approved|rejected|retired
    reviewed_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    review_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)
