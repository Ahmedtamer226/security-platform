"""Business continuity: BIA, SLA documents, CSIRT, breach notifications, AAR (SRS M12)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, UTCDateTime


class BusinessImpactAnalysis(Base):
    __tablename__ = "bia_records"
    __table_args__ = (
        # The invariant is also a database rule, so no code path can store a violation.
        CheckConstraint("rto_minutes + wrt_minutes <= mtd_minutes", name="ck_bia_invariant"),
        CheckConstraint("rpo_minutes >= 0", name="ck_bia_rpo"),
    )

    bia_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    process_name: Mapped[str] = mapped_column(String(150))
    description: Mapped[str] = mapped_column(Text)
    process_owner: Mapped[str] = mapped_column(String(120))
    asset_ids: Mapped[list] = mapped_column(JSON, default=list)
    mtd_minutes: Mapped[int] = mapped_column(Integer)
    rto_minutes: Mapped[int] = mapped_column(Integer)
    wrt_minutes: Mapped[int] = mapped_column(Integer)
    rpo_minutes: Mapped[int] = mapped_column(Integer)  # independent of the MTD invariant
    # {financial, operational, legal_regulatory, reputational, safety}: 1-5 each
    impact_ratings: Mapped[dict] = mapped_column(JSON)
    impact_class: Mapped[str] = mapped_column(String(10))  # low|medium|high|critical
    status: Mapped[str] = mapped_column(
        String(24), index=True
    )  # draft|pending_ciso_approval|approved|rejected
    version: Mapped[int] = mapped_column(Integer)
    approval_request_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_by: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class BIAVersion(Base):
    """Full snapshot of every BIA version (audit history)."""

    __tablename__ = "bia_versions"
    __table_args__ = (UniqueConstraint("bia_id", "version", name="uq_bia_version"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    bia_id: Mapped[str] = mapped_column(String(36), ForeignKey("bia_records.bia_id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    snapshot: Mapped[dict] = mapped_column(JSON)
    changed_by: Mapped[str] = mapped_column(String(120))
    change_note: Mapped[str] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class SlaDocument(Base):
    __tablename__ = "sla_documents"

    sla_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    vendor: Mapped[str] = mapped_column(String(150))
    title: Mapped[str] = mapped_column(String(300))
    original_filename: Mapped[str] = mapped_column(String(255))
    stored_filename: Mapped[str] = mapped_column(String(80))
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    page_count: Mapped[int] = mapped_column(Integer)
    bia_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    analysis: Mapped[dict] = mapped_column(JSON)
    uploaded_by: Mapped[str] = mapped_column(String(120))
    uploaded_at: Mapped[datetime] = mapped_column(UTCDateTime)


class CsirtMember(Base):
    __tablename__ = "csirt_members"

    member_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(120))  # synthetic people only
    username: Mapped[str | None] = mapped_column(String(64), nullable=True)  # links to a user
    role: Mapped[str] = mapped_column(String(32))
    responsibilities: Mapped[list] = mapped_column(JSON, default=list)
    escalation_level: Mapped[int] = mapped_column(Integer)  # 1 analyst, 2 lead, 3 management
    contact: Mapped[str] = mapped_column(String(120))  # placeholder channel, e.g. #csirt
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class IncidentAssignment(Base):
    __tablename__ = "incident_assignments"
    __table_args__ = (UniqueConstraint("incident_id", "member_id", name="uq_incident_member"),)

    assignment_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incidents.incident_id"), index=True
    )
    member_id: Mapped[str] = mapped_column(String(36), ForeignKey("csirt_members.member_id"))
    role_in_incident: Mapped[str] = mapped_column(String(32))
    # assigned|acknowledged|investigating|containing|recovering|closed
    response_status: Mapped[str] = mapped_column(String(16))
    escalation_level: Mapped[int] = mapped_column(Integer)
    notes: Mapped[list] = mapped_column(JSON, default=list)
    assigned_by: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class BreachRule(Base):
    """Notification deadline rule per regulation. Each must carry its legal citation."""

    __tablename__ = "breach_rules"

    regulation: Mapped[str] = mapped_column(String(16), primary_key=True)  # GDPR | EG-PDPL
    deadline_hours: Mapped[int] = mapped_column(Integer)
    authority: Mapped[str] = mapped_column(String(200))
    trigger: Mapped[str] = mapped_column(Text)  # the legal condition, in plain words
    citation: Mapped[str] = mapped_column(String(200))
    citation_chunk_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    source: Mapped[str] = mapped_column(String(16))  # built_in | admin
    configured_by: Mapped[str] = mapped_column(String(120))
    configured_at: Mapped[datetime] = mapped_column(UTCDateTime)


class BreachNotification(Base):
    __tablename__ = "breach_notifications"

    breach_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    incident_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("incidents.incident_id"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(200))
    jurisdiction: Mapped[str] = mapped_column(String(80))
    regulation: Mapped[str] = mapped_column(String(16))
    discovered_at: Mapped[datetime] = mapped_column(UTCDateTime)
    aware_at: Mapped[datetime] = mapped_column(UTCDateTime)
    personal_data_involved: Mapped[bool] = mapped_column(Boolean)
    risk_to_individuals: Mapped[str] = mapped_column(String(10))  # unlikely|likely|high
    # deadline fields are null when no rule applies or none is configured
    deadline_hours: Mapped[int | None] = mapped_column(Integer, nullable=True)
    deadline_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    legal_citation: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # assessment|pending_notification|notified|not_required|deadline_unconfigured
    status: Mapped[str] = mapped_column(String(24), index=True)
    responsible: Mapped[str] = mapped_column(String(120))
    notified_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    notified_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    authority_reference: Mapped[str | None] = mapped_column(String(120), nullable=True)
    determination_rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    determined_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    created_by: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class AfterActionReview(Base):
    __tablename__ = "after_action_reviews"
    __table_args__ = (UniqueConstraint("exercise_run_id", "version", name="uq_aar_version"),)

    aar_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    exercise_run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("exercises.exercise_run_id"), index=True
    )
    version: Mapped[int] = mapped_column(Integer)
    content: Mapped[dict] = mapped_column(JSON)  # computed from evidence; never hand-edited
    lessons_learned: Mapped[list] = mapped_column(JSON, default=list)  # human-written
    status: Mapped[str] = mapped_column(
        String(24), index=True
    )  # draft|pending_ciso_approval|approved|rejected
    approval_request_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    generated_by: Mapped[str] = mapped_column(String(120))
    generated_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)
