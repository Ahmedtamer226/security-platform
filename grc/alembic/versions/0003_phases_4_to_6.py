"""Phases 4-6: compliance mapping, treatment and approvals, business continuity.

Revision ID: 0003_phases_4_6
Revises: 0002_phase3
Create Date: 2026-12-24
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.database.base import UTCDateTime

revision = "0003_phases_4_6"
down_revision = "0002_phase3"
branch_labels = None
depends_on = None


def _s(name: str, length: int, nullable: bool = False, **kw) -> sa.Column:
    return sa.Column(name, sa.String(length), nullable=nullable, **kw)


def _t(name: str, nullable: bool = False) -> sa.Column:
    return sa.Column(name, UTCDateTime(), nullable=nullable)


def upgrade() -> None:
    # ---- Phase 4: compliance
    op.create_table(
        "compliance_requirements",
        _s("requirement_id", 36, primary_key=True),
        _s("framework_id", 32, index=True),
        _s("clause_id", 64),
        _s("title", 200),
        sa.Column("text", sa.Text(), nullable=False),
        sa.Column("chunk_id", sa.String(36), sa.ForeignKey("regulatory_chunks.chunk_id"),
                  nullable=True, index=True),
        _s("source_note", 300),
        sa.Column("applicable", sa.Boolean(), nullable=False),
        _s("implementation_status", 16, index=True),
        sa.Column("status_note", sa.Text(), nullable=True),
        sa.Column("evidence", sa.JSON(), nullable=False),
        _s("status_updated_by", 120, nullable=True),
        _t("status_updated_at", nullable=True),
        _s("created_by", 120),
        _t("created_at"),
        sa.UniqueConstraint("framework_id", "clause_id", name="uq_requirement_clause"),
    )
    op.create_table(
        "control_mappings",
        _s("mapping_id", 36, primary_key=True),
        sa.Column("source_requirement_id", sa.String(36),
                  sa.ForeignKey("compliance_requirements.requirement_id"), nullable=False,
                  index=True),
        _s("target_framework_id", 32, index=True),
        sa.Column("target_requirement_id", sa.String(36),
                  sa.ForeignKey("compliance_requirements.requirement_id"), nullable=True,
                  index=True),
        _s("classification", 20, index=True),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("source_text", sa.Text(), nullable=False),
        sa.Column("target_text", sa.Text(), nullable=True),
        sa.Column("supporting_evidence", sa.JSON(), nullable=False),
        sa.Column("similarity_score", sa.Float(), nullable=True),
        _s("similarity_method", 40, nullable=True),
        _s("review_status", 12, index=True),
        _s("reviewer", 120, nullable=True),
        sa.Column("review_note", sa.Text(), nullable=True),
        _t("reviewed_at", nullable=True),
        _s("created_by", 120),
        _t("created_at"),
        _t("updated_at"),
        sa.CheckConstraint("classification IN ('equivalent','overlapping','partial',"
                           "'framework_specific')", name="ck_mapping_class"),
    )
    # ---- Phase 5: treatment and approvals
    op.create_table(
        "treatment_plans",
        _s("treatment_id", 36, primary_key=True),
        sa.Column("risk_id", sa.String(36), sa.ForeignKey("risk_items.risk_id"),
                  nullable=False, index=True),
        _s("strategy", 10),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("required_resources", sa.JSON(), nullable=False),
        sa.Column("estimated_cost", sa.Integer(), nullable=False),
        sa.Column("expected_reduction", sa.Integer(), nullable=False),
        _s("owner", 120),
        _s("deadline", 10),
        _s("status", 24, index=True),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("mandatory", sa.Boolean(), nullable=False),
        sa.Column("depends_on", sa.JSON(), nullable=False),
        _s("approval_request_id", 36, nullable=True),
        sa.Column("completion_evidence", sa.Text(), nullable=True),
        _s("created_by", 120),
        _t("created_at"),
        _t("updated_at"),
        sa.CheckConstraint("strategy IN ('mitigate','transfer','avoid','accept')",
                           name="ck_treatment_strategy"),
        sa.CheckConstraint("estimated_cost >= 0", name="ck_treatment_cost"),
    )
    op.create_table(
        "approval_requests",
        _s("request_id", 36, primary_key=True),
        _s("request_type", 20, index=True),
        _s("subject_type", 16),
        _s("subject_id", 36, index=True),
        _s("treatment_id", 36, nullable=True),
        _s("title", 200),
        sa.Column("justification", sa.Text(), nullable=False),
        sa.Column("subject_snapshot", sa.JSON(), nullable=False),
        _s("valid_until", 10, nullable=True),
        _s("status", 24, index=True),
        _s("requested_by", 120),
        _t("requested_at"),
        _s("decided_by", 120, nullable=True),
        _t("decided_at", nullable=True),
        sa.Column("decision_rationale", sa.Text(), nullable=True),
        _s("signature", 64, nullable=True),
        _s("signature_alg", 32, nullable=True),
        sa.Column("signed_payload", sa.JSON(), nullable=True),
    )
    op.create_table(
        "approval_events",
        sa.Column("event_id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("request_id", sa.String(36), sa.ForeignKey("approval_requests.request_id"),
                  nullable=False, index=True),
        _s("action", 20),
        _s("actor", 120),
        sa.Column("note", sa.Text(), nullable=True),
        _t("created_at"),
    )
    # ---- Phase 6: business continuity
    op.create_table(
        "bia_records",
        _s("bia_id", 36, primary_key=True),
        _s("process_name", 150),
        sa.Column("description", sa.Text(), nullable=False),
        _s("process_owner", 120),
        sa.Column("asset_ids", sa.JSON(), nullable=False),
        sa.Column("mtd_minutes", sa.Integer(), nullable=False),
        sa.Column("rto_minutes", sa.Integer(), nullable=False),
        sa.Column("wrt_minutes", sa.Integer(), nullable=False),
        sa.Column("rpo_minutes", sa.Integer(), nullable=False),
        sa.Column("impact_ratings", sa.JSON(), nullable=False),
        _s("impact_class", 10),
        _s("status", 24, index=True),
        sa.Column("version", sa.Integer(), nullable=False),
        _s("approval_request_id", 36, nullable=True),
        _s("created_by", 120),
        _t("created_at"),
        _t("updated_at"),
        # The BIA invariant is also a database rule, so no code path can store a violation.
        sa.CheckConstraint("rto_minutes + wrt_minutes <= mtd_minutes", name="ck_bia_invariant"),
        sa.CheckConstraint("rpo_minutes >= 0", name="ck_bia_rpo"),
    )
    op.create_table(
        "bia_versions",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("bia_id", sa.String(36), sa.ForeignKey("bia_records.bia_id"),
                  nullable=False, index=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("snapshot", sa.JSON(), nullable=False),
        _s("changed_by", 120),
        _s("change_note", 500),
        _t("created_at"),
        sa.UniqueConstraint("bia_id", "version", name="uq_bia_version"),
    )
    op.create_table(
        "sla_documents",
        _s("sla_id", 36, primary_key=True),
        _s("vendor", 150),
        _s("title", 300),
        _s("original_filename", 255),
        _s("stored_filename", 80),
        _s("sha256", 64, index=True),
        sa.Column("page_count", sa.Integer(), nullable=False),
        _s("bia_id", 36, nullable=True),
        sa.Column("analysis", sa.JSON(), nullable=False),
        _s("uploaded_by", 120),
        _t("uploaded_at"),
    )
    op.create_table(
        "csirt_members",
        _s("member_id", 36, primary_key=True),
        _s("display_name", 120),
        _s("username", 64, nullable=True),
        _s("role", 32),
        sa.Column("responsibilities", sa.JSON(), nullable=False),
        sa.Column("escalation_level", sa.Integer(), nullable=False),
        _s("contact", 120),
        sa.Column("active", sa.Boolean(), nullable=False),
        _t("created_at"),
    )
    op.create_table(
        "incident_assignments",
        _s("assignment_id", 36, primary_key=True),
        sa.Column("incident_id", sa.String(36), sa.ForeignKey("incidents.incident_id"),
                  nullable=False, index=True),
        sa.Column("member_id", sa.String(36), sa.ForeignKey("csirt_members.member_id"),
                  nullable=False),
        _s("role_in_incident", 32),
        _s("response_status", 16),
        sa.Column("escalation_level", sa.Integer(), nullable=False),
        sa.Column("notes", sa.JSON(), nullable=False),
        _s("assigned_by", 120),
        _t("created_at"),
        _t("updated_at"),
        sa.UniqueConstraint("incident_id", "member_id", name="uq_incident_member"),
    )
    op.create_table(
        "breach_rules",
        _s("regulation", 16, primary_key=True),
        sa.Column("deadline_hours", sa.Integer(), nullable=False),
        _s("authority", 200),
        sa.Column("trigger", sa.Text(), nullable=False),
        _s("citation", 200),
        _s("citation_chunk_id", 36, nullable=True),
        _s("source", 16),
        _s("configured_by", 120),
        _t("configured_at"),
    )
    op.create_table(
        "breach_notifications",
        _s("breach_id", 36, primary_key=True),
        sa.Column("incident_id", sa.String(36), sa.ForeignKey("incidents.incident_id"),
                  nullable=True, index=True),
        _s("title", 200),
        _s("jurisdiction", 80),
        _s("regulation", 16),
        _t("discovered_at"),
        _t("aware_at"),
        sa.Column("personal_data_involved", sa.Boolean(), nullable=False),
        _s("risk_to_individuals", 10),
        sa.Column("deadline_hours", sa.Integer(), nullable=True),
        _t("deadline_at", nullable=True),
        sa.Column("legal_citation", sa.JSON(), nullable=True),
        _s("status", 24, index=True),
        _s("responsible", 120),
        _t("notified_at", nullable=True),
        _s("notified_by", 120, nullable=True),
        _s("authority_reference", 120, nullable=True),
        sa.Column("determination_rationale", sa.Text(), nullable=True),
        _s("determined_by", 120, nullable=True),
        _s("created_by", 120),
        _t("created_at"),
        _t("updated_at"),
    )
    op.create_table(
        "after_action_reviews",
        _s("aar_id", 36, primary_key=True),
        sa.Column("exercise_run_id", sa.String(36), sa.ForeignKey("exercises.exercise_run_id"),
                  nullable=False, index=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("content", sa.JSON(), nullable=False),
        sa.Column("lessons_learned", sa.JSON(), nullable=False),
        _s("status", 24, index=True),
        _s("approval_request_id", 36, nullable=True),
        _s("generated_by", 120),
        _t("generated_at"),
        _t("updated_at"),
        sa.UniqueConstraint("exercise_run_id", "version", name="uq_aar_version"),
    )


def downgrade() -> None:
    for table in ("after_action_reviews", "breach_notifications", "breach_rules",
                  "incident_assignments", "csirt_members", "sla_documents", "bia_versions",
                  "bia_records", "approval_events", "approval_requests", "treatment_plans",
                  "control_mappings", "compliance_requirements"):
        op.drop_table(table)
