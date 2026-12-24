"""Risk treatment plans and the CISO approval workflow (SRS M11)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, CheckConstraint, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, UTCDateTime


class TreatmentPlan(Base):
    __tablename__ = "treatment_plans"
    __table_args__ = (
        CheckConstraint(
            "strategy IN ('mitigate','transfer','avoid','accept')", name="ck_treatment_strategy"
        ),
        CheckConstraint("estimated_cost >= 0", name="ck_treatment_cost"),
    )

    treatment_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    risk_id: Mapped[str] = mapped_column(String(36), ForeignKey("risk_items.risk_id"), index=True)
    strategy: Mapped[str] = mapped_column(String(10))  # mitigate|transfer|avoid|accept
    description: Mapped[str] = mapped_column(Text)
    required_resources: Mapped[list] = mapped_column(JSON, default=list)
    estimated_cost: Mapped[int] = mapped_column(Integer)  # whole currency units
    # Expected reduction of the risk's residual score (1-25 scale points)
    expected_reduction: Mapped[int] = mapped_column(Integer)
    owner: Mapped[str] = mapped_column(String(120))
    deadline: Mapped[str] = mapped_column(String(10))  # YYYY-MM-DD
    # proposed|planned|in_progress|completed|cancelled|pending_ciso_approval|approved|rejected
    status: Mapped[str] = mapped_column(String(24), index=True)
    rationale: Mapped[str] = mapped_column(Text)
    mandatory: Mapped[bool] = mapped_column(Boolean, default=False)
    depends_on: Mapped[list] = mapped_column(JSON, default=list)  # treatment ids
    approval_request_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    completion_evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class ApprovalRequest(Base):
    """Anything that needs a human CISO decision.

    request_type: risk_acceptance | policy_exception | bia_approval | aar_signoff.
    The status leaves PENDING_CISO_APPROVAL only through approvals.service.decide (a human
    with approvals:decide, re-entering their password) or withdraw (the requester).
    """

    __tablename__ = "approval_requests"

    request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    request_type: Mapped[str] = mapped_column(String(20), index=True)
    subject_type: Mapped[str] = mapped_column(String(16))  # risk|policy|bia|aar
    subject_id: Mapped[str] = mapped_column(String(36), index=True)
    treatment_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    title: Mapped[str] = mapped_column(String(200))
    justification: Mapped[str] = mapped_column(Text)
    # Snapshot of what is being approved, so the decision is tied to fixed content
    subject_snapshot: Mapped[dict] = mapped_column(JSON)
    valid_until: Mapped[str | None] = mapped_column(String(10), nullable=True)
    # PENDING_CISO_APPROVAL | APPROVED | REJECTED | WITHDRAWN
    status: Mapped[str] = mapped_column(String(24), index=True)
    requested_by: Mapped[str] = mapped_column(String(120))
    requested_at: Mapped[datetime] = mapped_column(UTCDateTime)
    decided_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    decision_rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    signature: Mapped[str | None] = mapped_column(String(64), nullable=True)
    signature_alg: Mapped[str | None] = mapped_column(String(32), nullable=True)
    signed_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class ApprovalEvent(Base):
    """Append-only history of every approval request (rejected ones keep theirs)."""

    __tablename__ = "approval_events"

    event_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("approval_requests.request_id"), index=True
    )
    action: Mapped[str] = mapped_column(String(20))  # submitted|approved|rejected|withdrawn
    actor: Mapped[str] = mapped_column(String(120))
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
