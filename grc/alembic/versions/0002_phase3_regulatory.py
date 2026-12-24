"""Phase 3: regulatory documents and chunks, policy hierarchy, AI model registry.

Revision ID: 0002_phase3
Revises: 0001_phase1
Create Date: 2026-12-24
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.database.base import UTCDateTime

revision = "0002_phase3"
down_revision = "0001_phase1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "regulatory_documents",
        sa.Column("document_id", sa.String(36), primary_key=True),
        sa.Column("framework_id", sa.String(32), nullable=False, index=True),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("document_version", sa.String(64), nullable=True),
        sa.Column("publication_date", sa.String(10), nullable=True),
        sa.Column("source_note", sa.String(500), nullable=False),
        sa.Column("original_filename", sa.String(255), nullable=False),
        sa.Column("stored_filename", sa.String(80), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False, index=True),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("page_count", sa.Integer(), nullable=False),
        sa.Column("access_level", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, index=True),
        sa.Column("error", sa.String(500), nullable=True),
        sa.Column("chunk_count", sa.Integer(), nullable=False),
        sa.Column("flagged_chunk_count", sa.Integer(), nullable=False),
        sa.Column("embedder", sa.String(80), nullable=True),
        sa.Column("uploaded_by", sa.String(120), nullable=False),
        sa.Column("uploaded_at", UTCDateTime(), nullable=False),
        sa.Column("indexed_at", UTCDateTime(), nullable=True),
        sa.CheckConstraint("access_level IN ('public','internal','restricted')",
                           name="ck_regdoc_access"),
    )
    op.create_table(
        "regulatory_chunks",
        sa.Column("chunk_id", sa.String(36), primary_key=True),
        sa.Column("document_id", sa.String(36),
                  sa.ForeignKey("regulatory_documents.document_id"), nullable=False, index=True),
        sa.Column("framework_id", sa.String(32), nullable=False, index=True),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.Column("clause_id", sa.String(64), nullable=True, index=True),
        sa.Column("article_number", sa.String(16), nullable=True),
        sa.Column("page_start", sa.Integer(), nullable=False),
        sa.Column("page_end", sa.Integer(), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
        sa.Column("injection_flag", sa.Boolean(), nullable=False),
        sa.Column("meta", sa.JSON(), nullable=False),
    )
    op.create_table(
        "policies",
        sa.Column("policy_id", sa.String(36), primary_key=True),
        sa.Column("level", sa.String(16), nullable=False),
        sa.Column("parent_id", sa.String(36), sa.ForeignKey("policies.policy_id"),
                  nullable=True, index=True),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("topic", sa.String(200), nullable=False),
        sa.Column("owner", sa.String(120), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, index=True),
        sa.Column("current_version", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.String(120), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
        sa.Column("decided_by", sa.String(120), nullable=True),
        sa.Column("decided_at", UTCDateTime(), nullable=True),
        sa.Column("decision_rationale", sa.Text(), nullable=True),
    )
    op.create_table(
        "policy_versions",
        sa.Column("version_id", sa.String(36), primary_key=True),
        sa.Column("policy_id", sa.String(36), sa.ForeignKey("policies.policy_id"),
                  nullable=False, index=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("references", sa.JSON(), nullable=False),
        sa.Column("origin", sa.String(16), nullable=False),
        sa.Column("author", sa.String(120), nullable=False),
        sa.Column("change_note", sa.String(500), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.UniqueConstraint("policy_id", "version", name="uq_policy_version"),
    )
    op.create_table(
        "ai_models",
        sa.Column("model_id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("version", sa.String(64), nullable=False),
        sa.Column("team", sa.String(8), nullable=False),
        sa.Column("purpose", sa.Text(), nullable=False),
        sa.Column("owner", sa.String(120), nullable=False),
        sa.Column("input_data_categories", sa.JSON(), nullable=False),
        sa.Column("data_retention", sa.String(300), nullable=False),
        sa.Column("processing_location", sa.String(200), nullable=False),
        sa.Column("risks", sa.JSON(), nullable=False),
        sa.Column("prompt_injection_controls", sa.JSON(), nullable=False),
        sa.Column("security_controls", sa.JSON(), nullable=False),
        sa.Column("evaluation_results", sa.JSON(), nullable=False),
        sa.Column("applicable_requirements", sa.JSON(), nullable=False),
        sa.Column("approval_status", sa.String(16), nullable=False),
        sa.Column("reviewed_by", sa.String(120), nullable=True),
        sa.Column("reviewed_at", UTCDateTime(), nullable=True),
        sa.Column("review_notes", sa.Text(), nullable=True),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
    )


def downgrade() -> None:
    for table in ("ai_models", "policy_versions", "policies", "regulatory_chunks",
                  "regulatory_documents"):
        op.drop_table(table)
