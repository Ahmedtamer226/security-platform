"""Uploaded regulatory documents and their indexed chunks (text kept in the DB)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, UTCDateTime


class RegulatoryDocument(Base):
    __tablename__ = "regulatory_documents"

    document_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    framework_id: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(String(300))
    document_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    publication_date: Mapped[str | None] = mapped_column(String(10), nullable=True)
    source_note: Mapped[str] = mapped_column(String(500))  # where the copy came from
    original_filename: Mapped[str] = mapped_column(String(255))
    stored_filename: Mapped[str] = mapped_column(String(80))  # random name on disk
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size_bytes: Mapped[int] = mapped_column(Integer)
    page_count: Mapped[int] = mapped_column(Integer)
    # public | internal | restricted -> who may retrieve it (see rag service)
    access_level: Mapped[str] = mapped_column(String(16))
    # processing | indexed | failed
    status: Mapped[str] = mapped_column(String(16), index=True)
    error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    chunk_count: Mapped[int] = mapped_column(Integer, default=0)
    flagged_chunk_count: Mapped[int] = mapped_column(Integer, default=0)
    embedder: Mapped[str | None] = mapped_column(String(80), nullable=True)
    uploaded_by: Mapped[str] = mapped_column(String(120))
    uploaded_at: Mapped[datetime] = mapped_column(UTCDateTime)
    indexed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class RegulatoryChunk(Base):
    __tablename__ = "regulatory_chunks"

    chunk_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    document_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("regulatory_documents.document_id"), index=True
    )
    framework_id: Mapped[str] = mapped_column(String(32), index=True)
    ordinal: Mapped[int] = mapped_column(Integer)
    clause_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    article_number: Mapped[str | None] = mapped_column(String(16), nullable=True)
    page_start: Mapped[int] = mapped_column(Integer)
    page_end: Mapped[int] = mapped_column(Integer)
    text: Mapped[str] = mapped_column(Text)  # original extracted text (regulatory text)
    injection_flag: Mapped[bool] = mapped_column(Boolean, default=False)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
