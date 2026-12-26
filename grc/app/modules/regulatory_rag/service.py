"""M08 regulatory knowledge base: upload, indexing, retrieval and cited answers.

Upload flow: validate PDF -> store bytes under a random name -> document row `processing`
-> background task extracts pages, detects clauses, chunks, flags injection-like text,
embeds and indexes -> `indexed` (or `failed` with a reason). New documents are
searchable as soon as they are indexed; no restart is needed.

Ask flow: the caller's role decides which documents are visible -> the vector search is
restricted to those document ids -> results under the similarity threshold are dropped
-> if nothing remains, GRC answers "no supporting evidence" WITHOUT calling the LLM ->
otherwise the LLM explains the sanitised excerpts and must cite them; citations not in
the supplied set are discarded. Regulatory text and the AI explanation are returned
separately.
"""

from __future__ import annotations

import hashlib
import logging
import os
import uuid
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.core import audit
from app.core.authentication import Principal
from app.core.exceptions import APIError, not_found, schema_error
from app.core.permissions import Role
from app.models.regulatory import RegulatoryChunk, RegulatoryDocument
from app.modules.regulatory_rag import catalog, extraction, guard, obligations
from app.modules.regulatory_rag.backends import BackendUnavailable, RagBackends, StoredVector
from app.modules.regulatory_rag.pdf_security import PdfRejected, validate_pdf
from app.schemas.common import format_utc, utcnow

log = logging.getLogger("grc.rag")

ACCESS_LEVELS = ("public", "internal", "restricted")
# Which access levels each role may retrieve. Services never use the chatbot.
_VISIBLE: dict[Role, frozenset[str]] = {
    Role.RED_OPERATOR: frozenset({"public", "internal"}),
    Role.SOC_ANALYST: frozenset({"public", "internal"}),
    Role.CISO: frozenset(ACCESS_LEVELS),
    Role.ADMIN: frozenset(ACCESS_LEVELS),
}
MAX_HISTORY_TURNS = 6


def visible_levels(principal: Principal) -> frozenset[str]:
    return _VISIBLE.get(principal.role, frozenset())


def _can_see(principal: Principal, document: RegulatoryDocument) -> bool:
    return document.access_level in visible_levels(principal)


def document_to_dict(d: RegulatoryDocument) -> dict:
    return {
        "document_id": d.document_id,
        "framework_id": d.framework_id,
        "title": d.title,
        "document_version": d.document_version,
        "publication_date": d.publication_date,
        "source_note": d.source_note,
        "original_filename": d.original_filename,
        "sha256": d.sha256,
        "size_bytes": d.size_bytes,
        "page_count": d.page_count,
        "access_level": d.access_level,
        "status": d.status,
        "error": d.error,
        "chunk_count": d.chunk_count,
        "flagged_chunk_count": d.flagged_chunk_count,
        "embedder": d.embedder,
        "uploaded_by": d.uploaded_by,
        "uploaded_at": format_utc(d.uploaded_at),
        "indexed_at": format_utc(d.indexed_at) if d.indexed_at else None,
        "file_url": f"/api/v1/regulations/documents/{d.document_id}/file",
    }


# --------------------------------------------------------------------------- catalog


def framework_status(db: Session, principal: Principal) -> list[dict]:
    docs = [d for d in db.scalars(select(RegulatoryDocument)) if _can_see(principal, d)]
    result = []
    known_ids = [f.framework_id for f in catalog.FRAMEWORKS]
    for framework_id in [*known_ids, catalog.OTHER]:
        mine = [d for d in docs if d.framework_id == framework_id]
        if framework_id == catalog.OTHER and not mine:
            continue
        info = catalog.BY_ID.get(framework_id)
        indexed = [d for d in mine if d.status == "indexed"]
        result.append(
            {
                "framework_id": framework_id,
                "name": info.name if info else "Other uploaded regulations",
                "publisher": info.publisher if info else None,
                "obtain_from": info.obtain_from if info else None,
                "status": "available" if indexed else "unavailable",
                "message": None
                if indexed
                else "No authorized copy is indexed. An administrator must upload one.",
                "documents": [document_to_dict(d) for d in mine],
            }
        )
    return result


# ---------------------------------------------------------------------------- upload


def upload(
    db: Session,
    settings: Settings,
    principal: Principal,
    *,
    data: bytes,
    original_filename: str,
    framework_id: str,
    title: str,
    document_version: str | None,
    publication_date: str | None,
    source_note: str,
    access_level: str,
) -> RegulatoryDocument:
    if framework_id not in catalog.BY_ID and framework_id != catalog.OTHER:
        raise schema_error("Unknown framework_id", "framework_id")
    if access_level not in ACCESS_LEVELS:
        raise schema_error("access_level must be public, internal or restricted", "access_level")
    try:
        pdf = validate_pdf(data, settings.max_upload_bytes)
    except PdfRejected as exc:
        audit.record_now(
            _factory_of(db),
            principal.audit_actor,
            "regulation.upload_rejected",
            "regulation",
            details={"reason": str(exc), "filename": original_filename[:120]},
        )
        raise schema_error(str(exc), "file") from exc

    existing = db.scalar(
        select(RegulatoryDocument).where(
            RegulatoryDocument.sha256 == pdf.sha256,
            RegulatoryDocument.framework_id == framework_id,
        )
    )
    if existing is not None:
        raise APIError(
            409,
            "duplicate",
            "This file is already uploaded for this framework",
            "file",
            extra={"record": document_to_dict(existing)},
        )

    document_id = str(uuid.uuid4())
    stored = f"{document_id}.pdf"  # never the user's filename: no path tricks possible
    settings.uploads_dir.mkdir(parents=True, exist_ok=True)
    path = settings.uploads_dir / stored
    path.write_bytes(pdf.data)
    try:
        os.chmod(path, 0o640)
    except OSError:
        pass  # Windows ignores POSIX modes

    doc = RegulatoryDocument(
        document_id=document_id,
        framework_id=framework_id,
        title=title,
        document_version=document_version,
        publication_date=publication_date,
        source_note=source_note,
        original_filename=Path(original_filename).name[:255] or "upload.pdf",
        stored_filename=stored,
        sha256=pdf.sha256,
        size_bytes=len(pdf.data),
        page_count=pdf.page_count,
        access_level=access_level,
        status="processing",
        chunk_count=0,
        flagged_chunk_count=0,
        uploaded_by=principal.actor,
        uploaded_at=utcnow(),
    )
    db.add(doc)
    audit.record(
        db,
        principal.audit_actor,
        "regulation.uploaded",
        "regulation",
        document_id,
        details={
            "framework_id": framework_id,
            "pages": pdf.page_count,
            "sha256": pdf.sha256,
            "access_level": access_level,
        },
    )
    db.commit()
    return doc


def _factory_of(db: Session) -> sessionmaker[Session]:
    return sessionmaker(bind=db.get_bind(), autoflush=False, expire_on_commit=False)


def index_document(
    session_factory: sessionmaker[Session],
    backends: RagBackends,
    settings: Settings,
    document_id: str,
) -> None:
    """Background task: extract, chunk, embed and index one document."""
    with session_factory() as db:
        doc = db.get(RegulatoryDocument, document_id)
        if doc is None:
            return
        try:
            data = (settings.uploads_dir / doc.stored_filename).read_bytes()
            pages = extraction.extract_pages(data)
            if not any(p.text for p in pages):
                raise ValueError("No text layer found (scanned PDF?). OCR is not supported.")
            style = (
                catalog.BY_ID[doc.framework_id].clause_style
                if doc.framework_id in catalog.BY_ID
                else "generic"
            )
            chunks = extraction.chunk_segments(extraction.segment_clauses(pages, style))
            rows = []
            for chunk in chunks:
                _, flagged = guard.sanitise(chunk.text)
                rows.append(
                    RegulatoryChunk(
                        chunk_id=str(uuid.uuid4()),
                        document_id=doc.document_id,
                        framework_id=doc.framework_id,
                        ordinal=chunk.ordinal,
                        clause_id=chunk.clause_id,
                        article_number=chunk.article_number,
                        page_start=chunk.page_start,
                        page_end=chunk.page_end,
                        text=chunk.text,
                        injection_flag=flagged,
                        meta={},
                    )
                )
            vectors = backends.embedder.embed([r.text for r in rows])
            backends.store.delete_document(doc.document_id)
            backends.store.add(
                [
                    StoredVector(r.chunk_id, doc.document_id, v)
                    for r, v in zip(rows, vectors, strict=True)
                ]
            )
            db.add_all(rows)
            doc.status = "indexed"
            doc.error = None
            doc.chunk_count = len(rows)
            doc.flagged_chunk_count = sum(r.injection_flag for r in rows)
            doc.embedder = backends.embedder.name
            doc.indexed_at = utcnow()
            audit.record(
                db,
                audit.Actor("system", "system"),
                "regulation.indexed",
                "regulation",
                doc.document_id,
                details={
                    "chunks": len(rows),
                    "flagged": doc.flagged_chunk_count,
                    "embedder": doc.embedder,
                },
            )
            db.commit()
        except (BackendUnavailable, ValueError, OSError) as exc:
            db.rollback()
            doc = db.get(RegulatoryDocument, document_id)
            doc.status = "failed"
            doc.error = str(exc)[:500]
            audit.record(
                db,
                audit.Actor("system", "system"),
                "regulation.index_failed",
                "regulation",
                document_id,
                outcome="failure",
                details={"error": doc.error},
            )
            db.commit()


def get_document(db: Session, principal: Principal, document_id: str) -> RegulatoryDocument:
    doc = db.get(RegulatoryDocument, document_id)
    if doc is None or not _can_see(principal, doc):
        raise not_found("Unknown document_id", "document_id")  # don't reveal restricted docs
    return doc


def delete_document(
    db: Session, settings: Settings, backends: RagBackends, principal: Principal, document_id: str
) -> None:
    doc = get_document(db, principal, document_id)
    backends.store.delete_document(document_id)
    for chunk in db.scalars(
        select(RegulatoryChunk).where(RegulatoryChunk.document_id == document_id)
    ):
        db.delete(chunk)
    db.flush()
    db.delete(doc)
    audit.record(
        db,
        principal.audit_actor,
        "regulation.deleted",
        "regulation",
        document_id,
        details={"framework_id": doc.framework_id, "sha256": doc.sha256},
    )
    db.commit()
    (settings.uploads_dir / doc.stored_filename).unlink(missing_ok=True)


def get_chunk(db: Session, principal: Principal, chunk_id: str) -> dict:
    chunk = db.get(RegulatoryChunk, chunk_id)
    doc = db.get(RegulatoryDocument, chunk.document_id) if chunk else None
    if chunk is None or doc is None or not _can_see(principal, doc):
        raise not_found("Unknown chunk_id", "chunk_id")
    return {**_citation(chunk, doc, None, None), "text": chunk.text}


def document_obligations(db: Session, principal: Principal, document_id: str) -> dict:
    """M08-02: structured obligations of an indexed document, with clause and page."""
    doc = get_document(db, principal, document_id)
    if doc.status != "indexed":
        raise APIError(409, "conflict", "The document is not indexed yet")
    clauses: dict[str, list[RegulatoryChunk]] = {}
    for chunk in db.scalars(
        select(RegulatoryChunk)
        .where(RegulatoryChunk.document_id == document_id)
        .order_by(RegulatoryChunk.ordinal)
    ):
        clauses.setdefault(chunk.clause_id or f"page {chunk.page_start}", []).append(chunk)
    items = []
    for clause_id, chunks in clauses.items():
        for found in obligations.extract(obligations.join_chunks([c.text for c in chunks])):
            items.append(
                {
                    **found,
                    "clause_id": clause_id,
                    "article_number": chunks[0].article_number,
                    "page_start": chunks[0].page_start,
                    "page_end": chunks[-1].page_end,
                    "chunk_id": chunks[0].chunk_id,
                }
            )
    return {
        "document_id": doc.document_id,
        "title": doc.title,
        "framework_id": doc.framework_id,
        "method": "rule-based sentence extraction",
        "note": "Extracted automatically from the indexed text; check each against the page.",
        "obligations": items,
    }


# ------------------------------------------------------------------------ retrieval


@dataclass
class Retrieved:
    chunk: RegulatoryChunk
    document: RegulatoryDocument
    score: float


def retrieve(
    db: Session,
    backends: RagBackends,
    settings: Settings,
    principal: Principal,
    query: str,
    framework_ids: list[str] | None,
) -> tuple[list[Retrieved], int]:
    """Return (hits above threshold, number of documents searched)."""
    stmt = select(RegulatoryDocument).where(RegulatoryDocument.status == "indexed")
    if framework_ids:
        stmt = stmt.where(RegulatoryDocument.framework_id.in_(framework_ids))
    allowed = {d.document_id: d for d in db.scalars(stmt) if _can_see(principal, d)}
    if not allowed:
        return [], 0
    vector = backends.embedder.embed([query])[0]
    hits = backends.store.query(vector, settings.rag_top_k, list(allowed))
    results = []
    for hit in hits:
        if hit.score < settings.rag_min_score or hit.document_id not in allowed:
            continue  # second authorization check: never trust the store alone
        chunk = db.get(RegulatoryChunk, hit.chunk_id)
        if chunk is not None:
            results.append(Retrieved(chunk, allowed[hit.document_id], round(hit.score, 4)))
    return results, len(allowed)


def _citation(
    chunk: RegulatoryChunk, doc: RegulatoryDocument, source_id: str | None, score: float | None
) -> dict:
    return {
        "source_id": source_id,
        "chunk_id": chunk.chunk_id,
        "document_id": doc.document_id,
        "document_title": doc.title,
        "document_version": doc.document_version,
        "framework_id": chunk.framework_id,
        "clause_id": chunk.clause_id,
        "article_number": chunk.article_number,
        "page_start": chunk.page_start,
        "page_end": chunk.page_end,
        "score": score,
        "injection_flag": chunk.injection_flag,
        "document_url": f"/api/v1/regulations/documents/{doc.document_id}/file"
        f"#page={chunk.page_start}",
    }


def _label(r: Retrieved) -> str:
    ref = r.chunk.clause_id or (
        f"Article {r.chunk.article_number}" if r.chunk.article_number else "unnumbered"
    )
    return f"{r.chunk.framework_id} {ref}, p.{r.chunk.page_start}"


def ask(
    db: Session,
    backends: RagBackends,
    settings: Settings,
    principal: Principal,
    question: str,
    framework_ids: list[str] | None,
    history: list[tuple[str, str]],
) -> dict:
    question_hash = hashlib.sha256(question.encode()).hexdigest()[:16]
    base = {
        "question": question,
        "retrieval": {
            "embedder": backends.embedder.name,
            "store": backends.store.name,
            "top_k": settings.rag_top_k,
            "min_score": settings.rag_min_score,
        },
        "warnings": [],
    }
    try:
        hits, searched = retrieve(db, backends, settings, principal, question, framework_ids)
    except BackendUnavailable:
        return {
            **base,
            "status": "retrieval_unavailable",
            "explanation": {
                "text": "The embedding service is unavailable, so the "
                "knowledge base cannot be searched right now.",
                "ai_generated": False,
                "model": None,
            },
            "regulatory_text": [],
            "cited_source_ids": [],
        }

    if searched == 0:
        status, text = (
            "no_documents",
            (
                "No indexed regulatory documents are available to you for this question. "
                "An administrator must upload an authorized copy first."
            ),
        )
    elif not hits:
        status, text = (
            "no_evidence",
            (
                "I could not find supporting text in the indexed documents, so I will not "
                "answer this question. Try other wording or another framework."
            ),
        )
    else:
        status, text = None, ""
    if status:
        _audit_query(db, principal, question_hash, framework_ids, status, 0)
        return {
            **base,
            "status": status,
            "explanation": {"text": text, "ai_generated": False, "model": None},
            "regulatory_text": [],
            "cited_source_ids": [],
        }

    sources = []
    citations = []
    for i, hit in enumerate(hits, start=1):
        source_id = f"S{i}"
        safe_text, flagged = guard.sanitise(hit.chunk.text)
        sources.append((source_id, _label(hit), safe_text))
        citations.append(
            {**_citation(hit.chunk, hit.document, source_id, hit.score), "excerpt": hit.chunk.text}
        )
        if flagged or hit.chunk.injection_flag:
            base["warnings"].append(
                f"{source_id} contains text resembling instructions to an AI; it was "
                "neutralised before reaching the model."
            )

    valid_ids = {c["source_id"] for c in citations}
    prompt = guard.build_user_prompt(question, sources, history[-MAX_HISTORY_TURNS:])
    try:
        result = backends.llm.generate_json(
            guard.SYSTEM_PROMPT, prompt, guard.ANSWER_SCHEMA, task="regulatory_qa"
        )
        cited = [s for s in result.get("cited_source_ids", []) if s in valid_ids]
        answer = str(result.get("answer", "")).strip()
        insufficient = bool(result.get("insufficient_evidence"))
        if insufficient:
            status = "insufficient_evidence"
        elif not cited or not answer:
            status = "unsupported_answer_discarded"
            answer = (
                "The AI explanation was discarded because it did not cite the "
                "retrieved sources. The relevant regulatory text is shown below."
            )
        else:
            status = "answered"
        explanation = {
            "text": answer,
            "ai_generated": status != "unsupported_answer_discarded",
            "model": backends.llm.name,
        }
    except BackendUnavailable:
        status, cited = "llm_unavailable", []
        explanation = {
            "text": "The AI explanation is unavailable. The most relevant indexed "
            "regulatory text is listed below.",
            "ai_generated": False,
            "model": None,
        }

    _audit_query(db, principal, question_hash, framework_ids, status, len(citations))
    return {
        **base,
        "status": status,
        "explanation": explanation,
        "regulatory_text": citations,
        "cited_source_ids": cited,
    }


def _audit_query(
    db: Session,
    principal: Principal,
    question_hash: str,
    framework_ids: list[str] | None,
    status: str,
    sources: int,
) -> None:
    # The question itself is not stored (it may contain personal data); only its hash.
    audit.record(
        db,
        principal.audit_actor,
        "regulation.query",
        "regulation",
        details={
            "question_sha256_16": question_hash,
            "framework_ids": framework_ids or [],
            "status": status,
            "sources": sources,
        },
    )
    db.commit()
