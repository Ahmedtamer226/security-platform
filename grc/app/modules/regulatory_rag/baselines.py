"""M08-01: the control baselines that are indexed before anyone uploads anything.

The files under ``app/baselines/`` are short summaries in the team's own words, keyed by
the framework's identifiers. They are NOT the official text (ISO/IEC and PCI SSC text is
licensed) and each document says so wherever it is cited. An authorized copy uploaded by
an administrator (M08-02) is indexed next to them.

Loading is idempotent: an unchanged, indexed baseline is left alone, a failed or
half-indexed one is rebuilt, and administrator uploads are never touched.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.core import audit
from app.models.compliance import ComplianceRequirement
from app.models.regulatory import RegulatoryChunk, RegulatoryDocument
from app.modules.regulatory_rag import catalog
from app.modules.regulatory_rag.backends import BackendUnavailable, RagBackends, StoredVector
from app.schemas.common import utcnow

log = logging.getLogger("grc.baselines")

BASELINE_DIR = Path(__file__).resolve().parents[2] / "baselines"
ACTOR = "system:baseline"
SOURCE_NOTE = (
    "Team-authored summary baseline shipped with GRC. Not the official text: verify "
    "against an authorized copy."
)


def parse(path: Path) -> tuple[str, list[tuple[str, str, str]]]:
    """(document title, [(clause_id, short title, obligation)])."""
    lines = path.read_text(encoding="utf-8").splitlines()
    title = lines[0].lstrip("# ").strip()
    clauses = []
    for line in lines[1:]:
        if not line.strip() or line.startswith("#"):
            continue
        clause_id, short, obligation = (part.strip() for part in line.split("|", 2))
        clauses.append((clause_id, short, obligation))
    return title, clauses


def load(
    session_factory: sessionmaker[Session], backends: RagBackends, settings: Settings
) -> list[str]:
    """Index every missing baseline. Returns the framework ids that could not be indexed."""
    failed = []
    for framework in catalog.FRAMEWORKS:
        path = BASELINE_DIR / f"{framework.framework_id}.txt"
        try:
            with session_factory() as db:
                _load_one(db, backends, settings, framework.framework_id, path)
        except (BackendUnavailable, OSError) as exc:
            log.warning("baseline %s not indexed: %s", framework.framework_id, exc)
            failed.append(framework.framework_id)
    return failed


def _load_one(
    db: Session, backends: RagBackends, settings: Settings, framework_id: str, path: Path
) -> None:
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    doc = db.scalar(
        select(RegulatoryDocument).where(
            RegulatoryDocument.framework_id == framework_id,
            RegulatoryDocument.uploaded_by == ACTOR,
        )
    )
    if (
        doc is not None
        and doc.sha256 == digest
        and doc.status == "indexed"
        and doc.embedder == backends.embedder.name  # a new model needs new vectors
        and settings.vector_store != "memory"  # the test store is empty after a restart
    ):
        return
    title, clauses = parse(path)
    document_id = doc.document_id if doc else str(uuid.uuid4())
    texts = [f"{framework_id} {cid} {short}\n{text}" for cid, short, text in clauses]
    vectors = backends.embedder.embed(texts)  # before any write: a failure changes nothing

    if doc is None:
        doc = RegulatoryDocument(document_id=document_id, framework_id=framework_id)
        db.add(doc)
    stored = f"{document_id}.txt"
    settings.uploads_dir.mkdir(parents=True, exist_ok=True)
    (settings.uploads_dir / stored).write_bytes(data)
    doc.title = f"{title} (summary baseline)"
    doc.source_note = SOURCE_NOTE
    doc.original_filename = path.name
    doc.stored_filename = stored
    doc.sha256 = digest
    doc.size_bytes = len(data)
    doc.page_count = 1
    doc.access_level = "public"
    doc.status = "indexed"
    doc.error = None
    doc.chunk_count = len(clauses)
    doc.flagged_chunk_count = 0
    doc.embedder = backends.embedder.name
    doc.uploaded_by = ACTOR
    doc.uploaded_at = doc.indexed_at = utcnow()
    db.flush()

    # Chunk ids are stable per clause, so requirements keep pointing at them on upgrade.
    ids = [str(uuid.uuid5(uuid.NAMESPACE_URL, f"{framework_id}/{c[0]}")) for c in clauses]
    existing = {
        c.chunk_id: c
        for c in db.scalars(
            select(RegulatoryChunk).where(RegulatoryChunk.document_id == document_id)
        )
    }
    have = set(
        db.scalars(
            select(ComplianceRequirement.clause_id).where(
                ComplianceRequirement.framework_id == framework_id
            )
        )
    )
    for ordinal, (chunk_id, (clause_id, short, _), text) in enumerate(
        zip(ids, clauses, texts, strict=True)
    ):
        chunk = existing.get(chunk_id)
        if chunk is None:
            chunk = RegulatoryChunk(chunk_id=chunk_id, document_id=document_id)
            db.add(chunk)
        chunk.framework_id = framework_id
        chunk.ordinal = ordinal
        chunk.clause_id = clause_id
        chunk.article_number = (
            clause_id.removeprefix("Art. ") if clause_id.startswith("Art. ") else None
        )
        chunk.page_start = chunk.page_end = 1
        chunk.text = text
        chunk.injection_flag = False
        chunk.meta = {"baseline": True}
        db.flush()
        if clause_id not in have:
            db.add(
                ComplianceRequirement(
                    requirement_id=str(uuid.uuid4()),
                    framework_id=framework_id,
                    clause_id=clause_id,
                    title=short[:200],
                    text=text,
                    chunk_id=chunk_id,
                    source_note=SOURCE_NOTE,
                    applicable=True,
                    implementation_status="not_assessed",
                    evidence=[],
                    created_by=ACTOR,
                    created_at=utcnow(),
                )
            )
    audit.record(
        db,
        audit.Actor("system", "system"),
        "regulation.baseline_indexed",
        "regulation",
        document_id,
        details={"framework_id": framework_id, "clauses": len(clauses)},
    )
    db.commit()
    backends.store.delete_document(document_id)
    backends.store.add(
        [StoredVector(i, document_id, v) for i, v in zip(ids, vectors, strict=True)]
    )
