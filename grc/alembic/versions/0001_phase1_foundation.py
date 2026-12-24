"""Phase 1 foundation: assets, exercises, findings, incidents, risks, audit, users.

Revision ID: 0001_phase1
Revises:
Create Date: 2026-12-24
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.database.base import UTCDateTime

revision = "0001_phase1"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "assets",
        sa.Column("asset_id", sa.String(36), primary_key=True),
        sa.Column("hostname", sa.String(253), nullable=False),
        sa.Column("ip_or_url", sa.String(2048), nullable=False),
        sa.Column("asset_type", sa.String(40), nullable=False),
        sa.Column("business_owner", sa.String(120), nullable=False),
        sa.Column("department", sa.String(120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("criticality_tier", sa.Integer(), nullable=False),
        sa.Column("mtd_minutes", sa.Integer(), nullable=False),
        sa.Column("rpo_minutes", sa.Integer(), nullable=False),
        sa.Column("applicable_standards", sa.JSON(), nullable=False),
        sa.Column("depends_on", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
        sa.CheckConstraint("criticality_tier BETWEEN 1 AND 4", name="ck_asset_tier"),
        sa.CheckConstraint("mtd_minutes > 0", name="ck_asset_mtd"),
        sa.CheckConstraint("rpo_minutes >= 0", name="ck_asset_rpo"),
        sa.CheckConstraint("status IN ('active', 'inactive')", name="ck_asset_status"),
    )
    op.create_index("ix_assets_hostname", "assets", ["hostname"], unique=True)
    for col in ("asset_type", "department", "criticality_tier", "status"):
        op.create_index(f"ix_assets_{col}", "assets", [col])

    op.create_table(
        "exercises",
        sa.Column("exercise_run_id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("started_at", UTCDateTime(), nullable=False),
        sa.Column("ended_at", UTCDateTime(), nullable=True),
        sa.Column("started_by", sa.String(120), nullable=False),
        sa.Column("ended_by", sa.String(120), nullable=True),
        sa.Column("aar_status", sa.String(24), nullable=False),
        sa.CheckConstraint("status IN ('active', 'ended')", name="ck_exercise_status"),
    )
    op.create_index("uq_exercise_one_active", "exercises", ["status"], unique=True,
                    sqlite_where=sa.text("status = 'active'"),
                    postgresql_where=sa.text("status = 'active'"))

    op.create_table(
        "findings",
        sa.Column("finding_id", sa.String(36), primary_key=True),
        sa.Column("exercise_run_id", sa.String(36),
                  sa.ForeignKey("exercises.exercise_run_id"), nullable=False),
        sa.Column("asset_id", sa.String(36), sa.ForeignKey("assets.asset_id"), nullable=False),
        sa.Column("poc_id", sa.String(36), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("cwe", sa.String(12), nullable=False),
        sa.Column("mitre_attack_id", sa.String(12), nullable=False),
        sa.Column("cvss_vector", sa.String(64), nullable=False),
        sa.Column("cvss_score", sa.Float(), nullable=False),
        sa.Column("severity", sa.String(10), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("detected_at", UTCDateTime(), nullable=False),
        sa.Column("received_at", UTCDateTime(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("sarif", sa.JSON(), nullable=False),
    )
    for col in ("exercise_run_id", "asset_id", "poc_id", "severity", "received_at"):
        op.create_index(f"ix_findings_{col}", "findings", [col])
    op.create_index("ix_findings_exercise_received", "findings",
                    ["exercise_run_id", "received_at"])

    op.create_table(
        "incidents",
        sa.Column("incident_id", sa.String(36), primary_key=True),
        sa.Column("exercise_run_id", sa.String(36),
                  sa.ForeignKey("exercises.exercise_run_id"), nullable=False),
        sa.Column("asset_id", sa.String(36), sa.ForeignKey("assets.asset_id"), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("containment_action", sa.String(20), nullable=False),
        sa.Column("containment_status", sa.String(20), nullable=False),
        sa.Column("residual_applied", sa.Boolean(), nullable=False),
        sa.Column("residual_applied_revision", sa.Integer(), nullable=True),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("first_received_at", UTCDateTime(), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
    )
    for col in ("exercise_run_id", "asset_id", "containment_status", "updated_at"):
        op.create_index(f"ix_incidents_{col}", "incidents", [col])

    op.create_table(
        "incident_revisions",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("incident_id", sa.String(36), sa.ForeignKey("incidents.incident_id"),
                  nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("received_at", UTCDateTime(), nullable=False),
        sa.UniqueConstraint("incident_id", "revision", name="uq_incident_revision"),
    )
    op.create_index("ix_incident_revisions_incident_id", "incident_revisions", ["incident_id"])

    op.create_table(
        "risk_items",
        sa.Column("risk_id", sa.String(36), primary_key=True),
        sa.Column("asset_id", sa.String(36), sa.ForeignKey("assets.asset_id"), nullable=False),
        sa.Column("finding_id", sa.String(36), sa.ForeignKey("findings.finding_id"),
                  nullable=True, unique=True),
        sa.Column("exercise_run_id", sa.String(36), nullable=True),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("vulnerability", sa.String(200), nullable=False),
        sa.Column("stride", sa.JSON(), nullable=False),
        sa.Column("methodology", sa.String(40), nullable=False),
        sa.Column("risk_owner", sa.String(120), nullable=False),
        sa.Column("existing_controls", sa.JSON(), nullable=False),
        *[sa.Column(f"{kind}_{part}", sa.Integer(), nullable=False)
          for kind in ("inherent", "residual") for part in ("likelihood", "impact", "score")],
        sa.Column("inherent_rating", sa.String(10), nullable=False),
        sa.Column("residual_rating", sa.String(10), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("treatment_status", sa.String(24), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("last_assessed_at", UTCDateTime(), nullable=False),
    )
    for col in ("asset_id", "exercise_run_id", "residual_rating", "status"):
        op.create_index(f"ix_risk_items_{col}", "risk_items", [col])

    op.create_table(
        "risk_events",
        sa.Column("event_id", sa.String(36), primary_key=True),
        sa.Column("risk_id", sa.String(36), sa.ForeignKey("risk_items.risk_id"), nullable=False),
        sa.Column("asset_id", sa.String(36), nullable=False),
        sa.Column("source_type", sa.String(16), nullable=False),
        sa.Column("source_id", sa.String(36), nullable=False),
        sa.Column("inherent_before", sa.Integer(), nullable=True),
        sa.Column("inherent_after", sa.Integer(), nullable=False),
        sa.Column("residual_before", sa.Integer(), nullable=True),
        sa.Column("residual_after", sa.Integer(), nullable=False),
        sa.Column("asset_exposure_before", sa.Integer(), nullable=False),
        sa.Column("asset_exposure_after", sa.Integer(), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.UniqueConstraint("risk_id", "source_type", "source_id", name="uq_risk_event_source"),
    )
    for col in ("risk_id", "asset_id", "created_at"):
        op.create_index(f"ix_risk_events_{col}", "risk_events", [col])

    op.create_table(
        "audit_events",
        sa.Column("event_id", sa.String(36), primary_key=True),
        sa.Column("timestamp", UTCDateTime(), nullable=False),
        sa.Column("actor", sa.String(120), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("resource_type", sa.String(32), nullable=False),
        sa.Column("resource_id", sa.String(64), nullable=True),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("exercise_run_id", sa.String(36), nullable=True),
        sa.Column("request_id", sa.String(36), nullable=True),
        sa.Column("metadata", sa.JSON(), nullable=False),
    )
    for col in ("timestamp", "actor", "action", "resource_type", "exercise_run_id"):
        op.create_index(f"ix_audit_events_{col}", "audit_events", [col])

    op.create_table(
        "users",
        sa.Column("user_id", sa.String(36), primary_key=True),
        sa.Column("username", sa.String(64), nullable=False),
        sa.Column("display_name", sa.String(120), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_users_username", "users", ["username"], unique=True)

    op.create_table(
        "user_sessions",
        sa.Column("token_hash", sa.String(64), primary_key=True),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.user_id"), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("expires_at", UTCDateTime(), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False),
    )
    op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"])


def downgrade() -> None:
    for table in ("user_sessions", "users", "audit_events", "risk_events", "risk_items",
                  "incident_revisions", "incidents", "findings", "exercises", "assets"):
        op.drop_table(table)
