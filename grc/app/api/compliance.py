"""M09 compliance mapping, gap analysis and traceability routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.authentication import Principal, require
from app.core.permissions import Perm
from app.database.session import get_db
from app.modules.compliance import service as svc
from app.schemas.compliance import (
    ImportRequest,
    MappingCreate,
    MappingReview,
    MappingUpdate,
    RationaleRequest,
    RequirementCreate,
    StatusUpdate,
)

router = APIRouter(prefix="/api/v1/compliance", tags=["compliance"])
STATUS = "^(not_assessed|implemented|partial|missing)$"
CLASS = "^(equivalent|overlapping|partial|framework_specific)$"


@router.get("/requirements")
def list_requirements(
    framework_id: Annotated[str | None, Query(max_length=32)] = None,
    status: Annotated[str | None, Query(pattern=STATUS)] = None,
    _: Principal = Depends(require(Perm.COMPLIANCE_READ)),
    db: Session = Depends(get_db),
) -> list[dict]:
    return [svc.req_to_dict(r) for r in svc.list_requirements(db, framework_id, status)]


@router.post(
    "/requirements",
    status_code=201,
    summary="Add a requirement from an indexed chunk or an authorized source",
)
def create_requirement(
    body: RequirementCreate,
    principal: Principal = Depends(require(Perm.COMPLIANCE_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.req_to_dict(svc.create_requirement(db, principal, body.model_dump()))


@router.post(
    "/requirements/import",
    status_code=201,
    summary="One requirement per numbered clause of an indexed document",
)
def import_requirements(
    body: ImportRequest,
    principal: Principal = Depends(require(Perm.COMPLIANCE_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.import_from_document(db, principal, body.document_id)


@router.get("/requirements/{requirement_id}")
def get_requirement(
    requirement_id: str,
    _: Principal = Depends(require(Perm.COMPLIANCE_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.req_to_dict(svc.get_requirement(db, requirement_id))


@router.put(
    "/requirements/{requirement_id}/status",
    summary="Set implementation status (evidence rules enforced)",
)
def set_status(
    requirement_id: str,
    body: StatusUpdate,
    principal: Principal = Depends(require(Perm.COMPLIANCE_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.set_status(db, principal, requirement_id, body.model_dump(mode="json"))


@router.get(
    "/requirements/{requirement_id}/candidates",
    summary="Similarity-ranked mapping candidates (never a classification)",
)
def candidates(
    request: Request,
    requirement_id: str,
    target_framework_id: Annotated[str, Query(max_length=32)],
    _: Principal = Depends(require(Perm.COMPLIANCE_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.candidates(db, request.app.state.rag, requirement_id, target_framework_id)


@router.post(
    "/mappings/draft-rationale",
    summary="AI-drafted rationale with clause quotes (stores nothing)",
)
def draft_rationale(
    request: Request,
    body: RationaleRequest,
    principal: Principal = Depends(require(Perm.COMPLIANCE_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.draft_rationale(
        db,
        request.app.state.rag,
        principal,
        body.source_requirement_id,
        body.target_requirement_id,
    )


@router.get("/mappings")
def list_mappings(
    framework_id: Annotated[str | None, Query(max_length=32)] = None,
    classification: Annotated[str | None, Query(pattern=CLASS)] = None,
    review_status: Annotated[str | None, Query(pattern="^(proposed|approved|rejected)$")] = None,
    _: Principal = Depends(require(Perm.COMPLIANCE_READ)),
    db: Session = Depends(get_db),
) -> list[dict]:
    return [
        svc.map_to_dict(db, m)
        for m in svc.list_mappings(db, framework_id, classification, review_status)
    ]


@router.post(
    "/mappings", status_code=201, summary="Propose a classified mapping with rationale and evidence"
)
def create_mapping(
    body: MappingCreate,
    principal: Principal = Depends(require(Perm.COMPLIANCE_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.map_to_dict(db, svc.create_mapping(db, principal, body.model_dump(mode="json")))


@router.get("/mappings/{mapping_id}")
def get_mapping(
    mapping_id: str,
    _: Principal = Depends(require(Perm.COMPLIANCE_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.map_to_dict(db, svc.get_mapping(db, mapping_id))


@router.patch("/mappings/{mapping_id}", summary="Edit; the mapping returns to proposed")
def update_mapping(
    mapping_id: str,
    body: MappingUpdate,
    principal: Principal = Depends(require(Perm.COMPLIANCE_WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    changes = body.model_dump(mode="json", exclude_unset=True)
    return svc.map_to_dict(db, svc.update_mapping(db, principal, mapping_id, changes))


@router.post("/mappings/{mapping_id}/review", summary="Approve or reject (not your own)")
def review_mapping(
    mapping_id: str,
    body: MappingReview,
    principal: Principal = Depends(require(Perm.COMPLIANCE_REVIEW)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.map_to_dict(
        db, svc.review_mapping(db, principal, mapping_id, body.decision, body.note)
    )


@router.get("/gap-analysis")
def gap_analysis(
    _: Principal = Depends(require(Perm.COMPLIANCE_READ)), db: Session = Depends(get_db)
) -> dict:
    return svc.gap_analysis(db)


@router.get(
    "/traceability", summary="Graph: clause -> control -> policy -> Red/Blue evidence -> risk"
)
def traceability(
    framework_id: Annotated[str | None, Query(max_length=32)] = None,
    requirement_id: Annotated[str | None, Query(max_length=36)] = None,
    principal: Principal = Depends(require(Perm.COMPLIANCE_READ)),
    db: Session = Depends(get_db),
) -> dict:
    return svc.traceability(db, principal, framework_id, requirement_id)


@router.get("/traceability/nodes/{node_id}", summary="One node with its relationships")
def traceability_node(
    node_id: str,
    principal: Principal = Depends(require(Perm.COMPLIANCE_READ)),
    db: Session = Depends(get_db),
) -> dict:
    graph = svc.traceability(db, principal)
    for node in graph["nodes"]:
        if node["id"] == node_id:
            return node
    from app.core.exceptions import not_found

    raise not_found("Unknown node id", "node_id")
