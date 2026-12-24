"""Compliance requirements, cross-framework mappings and evidence (SRS M09)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, UTCDateTime


class ComplianceRequirement(Base):
    """One clause/control of a framework that the organisation must meet.

    Text comes from an indexed regulatory chunk (preferred: it carries page and document)
    or is typed by an administrator from an authorized copy. GRC never invents clauses.
    """

    __tablename__ = "compliance_requirements"
    __table_args__ = (UniqueConstraint("framework_id", "clause_id", name="uq_requirement_clause"),)

    requirement_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    framework_id: Mapped[str] = mapped_column(String(32), index=True)
    clause_id: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(200))
    text: Mapped[str] = mapped_column(Text)  # original requirement text
    chunk_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("regulatory_chunks.chunk_id"), nullable=True, index=True
    )
    source_note: Mapped[str] = mapped_column(String(300))
    applicable: Mapped[bool] = mapped_column(Boolean, default=True)
    # not_assessed (= awaiting review) | implemented | partial | missing
    implementation_status: Mapped[str] = mapped_column(String(16), index=True)
    status_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    # [{type: policy|finding|incident|risk|document, ref, note}] - checked to exist
    evidence: Mapped[list] = mapped_column(JSON, default=list)
    status_updated_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    status_updated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_by: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class ControlMapping(Base):
    """A human-classified relationship between requirements of two frameworks."""

    __tablename__ = "control_mappings"
    __table_args__ = (
        CheckConstraint(
            "classification IN ('equivalent','overlapping','partial','framework_specific')",
            name="ck_mapping_class",
        ),
    )

    mapping_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    source_requirement_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("compliance_requirements.requirement_id"), index=True
    )
    target_framework_id: Mapped[str] = mapped_column(String(32), index=True)
    # null only for framework_specific (no counterpart in the target framework)
    target_requirement_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("compliance_requirements.requirement_id"), nullable=True, index=True
    )
    # equivalent | overlapping | partial | framework_specific
    classification: Mapped[str] = mapped_column(String(20), index=True)
    rationale: Mapped[str] = mapped_column(Text)
    # Snapshot of both clause texts at the time of classification (the evidence reviewed)
    source_text: Mapped[str] = mapped_column(Text)
    target_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    supporting_evidence: Mapped[list] = mapped_column(JSON, default=list)
    similarity_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    similarity_method: Mapped[str | None] = mapped_column(String(40), nullable=True)
    review_status: Mapped[str] = mapped_column(String(12), index=True)  # proposed|approved|rejected
    reviewer: Mapped[str | None] = mapped_column(String(120), nullable=True)
    review_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_by: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)
