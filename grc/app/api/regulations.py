"""M08 regulatory knowledge base routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import audit
from app.core.authentication import Principal, require
from app.core.exceptions import schema_error
from app.core.permissions import Perm
from app.database.session import get_db
from app.models.regulatory import RegulatoryDocument
from app.modules.regulatory_rag import service as rag
from app.schemas.regulatory import AskRequest

router = APIRouter(prefix="/api/v1/regulations", tags=["regulations"])
DATE_PATTERN = r"^\d{4}-\d{2}-\d{2}$"


@router.get("/frameworks", summary="The 7 required frameworks and whether each is available")
def frameworks(
    principal: Principal = Depends(require(Perm.REGULATION_READ)), db: Session = Depends(get_db)
) -> list[dict]:
    return rag.framework_status(db, principal)


@router.post(
    "/documents",
    status_code=202,
    summary="Upload an authorized regulation PDF; it is indexed in the background",
)
def upload_document(
    request: Request,
    background: BackgroundTasks,
    file: Annotated[UploadFile, File()],
    framework_id: Annotated[str, Form(max_length=32)],
    title: Annotated[str, Form(min_length=3, max_length=300)],
    source_note: Annotated[
        str, Form(min_length=5, max_length=500, description="Where this authorized copy came from")
    ],
    document_version: Annotated[str | None, Form(max_length=64)] = None,
    publication_date: Annotated[str | None, Form(pattern=DATE_PATTERN)] = None,
    access_level: Annotated[str, Form()] = "internal",
    principal: Principal = Depends(require(Perm.REGULATION_UPLOAD)),
    db: Session = Depends(get_db),
) -> JSONResponse:
    settings = request.app.state.settings
    data = file.file.read(settings.max_upload_bytes + 1)  # bounded read, never unbounded
    if len(data) > settings.max_upload_bytes:
        raise schema_error("The file is too large", "file")
    doc = rag.upload(
        db,
        settings,
        principal,
        data=data,
        original_filename=file.filename or "upload.pdf",
        framework_id=framework_id,
        title=title,
        document_version=document_version,
        publication_date=publication_date,
        source_note=source_note,
        access_level=access_level,
    )
    background.add_task(
        rag.index_document,
        request.app.state.session_factory,
        request.app.state.rag,
        settings,
        doc.document_id,
    )
    return JSONResponse(status_code=202, content=rag.document_to_dict(doc))


@router.get("/documents")
def list_documents(
    principal: Principal = Depends(require(Perm.REGULATION_READ)), db: Session = Depends(get_db)
) -> list[dict]:
    docs = db.scalars(select(RegulatoryDocument).order_by(RegulatoryDocument.uploaded_at.desc()))
    return [rag.document_to_dict(d) for d in docs if rag._can_see(principal, d)]


@router.get("/documents/{document_id}", summary="Document metadata and processing status")
def get_document(
    document_id: str,
    principal: Principal = Depends(require(Perm.REGULATION_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return rag.document_to_dict(rag.get_document(db, principal, document_id))


@router.get(
    "/documents/{document_id}/obligations",
    summary="Structured obligations (actor, duty, type) with page citations",
)
def document_obligations(
    document_id: str,
    principal: Principal = Depends(require(Perm.REGULATION_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return rag.document_obligations(db, principal, document_id)


@router.get("/documents/{document_id}/file", summary="Download the indexed source file")
def download_document(
    request: Request,
    document_id: str,
    principal: Principal = Depends(require(Perm.REGULATION_READ)),
    db: Session = Depends(get_db),
) -> FileResponse:
    doc = rag.get_document(db, principal, document_id)
    audit.record(db, principal.audit_actor, "regulation.downloaded", "regulation", document_id)
    db.commit()
    return FileResponse(
        request.app.state.settings.uploads_dir / doc.stored_filename,
        media_type="text/plain" if doc.stored_filename.endswith(".txt") else "application/pdf",
        filename=doc.original_filename,  # sent as attachment
    )


@router.post("/documents/{document_id}/reindex", status_code=202)
def reindex_document(
    request: Request,
    background: BackgroundTasks,
    document_id: str,
    principal: Principal = Depends(require(Perm.REGULATION_MANAGE)),
    db: Session = Depends(get_db),
) -> dict:
    doc = rag.get_document(db, principal, document_id)
    from app.models.regulatory import RegulatoryChunk

    for chunk in db.scalars(
        select(RegulatoryChunk).where(RegulatoryChunk.document_id == document_id)
    ):
        db.delete(chunk)
    doc.status, doc.error, doc.chunk_count = "processing", None, 0
    audit.record(
        db, principal.audit_actor, "regulation.reindex_requested", "regulation", document_id
    )
    db.commit()
    background.add_task(
        rag.index_document,
        request.app.state.session_factory,
        request.app.state.rag,
        request.app.state.settings,
        document_id,
    )
    return rag.document_to_dict(doc)


@router.delete("/documents/{document_id}", status_code=204)
def delete_document(
    request: Request,
    document_id: str,
    principal: Principal = Depends(require(Perm.REGULATION_MANAGE)),
    db: Session = Depends(get_db),
) -> None:
    rag.delete_document(
        db, request.app.state.settings, request.app.state.rag, principal, document_id
    )


@router.get("/chunks/{chunk_id}", summary="Full text of one indexed passage")
def get_chunk(
    chunk_id: str,
    principal: Principal = Depends(require(Perm.REGULATION_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return rag.get_chunk(db, principal, chunk_id)


@router.post("/ask", summary="Ask the regulatory assistant (cited answers only)")
def ask(
    request: Request,
    body: AskRequest,
    principal: Principal = Depends(require(Perm.REGULATION_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return rag.ask(
        db,
        request.app.state.rag,
        request.app.state.settings,
        principal,
        body.question,
        body.framework_ids,
        [(t.question, t.answer) for t in body.history],
    )
