from __future__ import annotations

from typing import Literal

from pydantic import Field

from app.schemas.common import ApiModel

Classification = Literal["equivalent", "overlapping", "partial", "framework_specific"]


class RequirementCreate(ApiModel):
    framework_id: str = Field(min_length=2, max_length=32)
    title: str = Field(min_length=3, max_length=200)
    clause_id: str | None = Field(default=None, min_length=1, max_length=64)
    chunk_id: str | None = Field(default=None, min_length=36, max_length=36)
    text: str | None = Field(default=None, min_length=10, max_length=20_000)
    source_note: str | None = Field(default=None, min_length=10, max_length=300)


class ImportRequest(ApiModel):
    document_id: str = Field(min_length=36, max_length=36)


class EvidenceItem(ApiModel):
    type: Literal["policy", "finding", "incident", "risk", "document"]
    ref: str | None = Field(default=None, max_length=200)
    note: str = Field(default="", max_length=1000)


class StatusUpdate(ApiModel):
    implementation_status: Literal["not_assessed", "implemented", "partial", "missing"]
    applicable: bool = True
    status_note: str | None = Field(default=None, min_length=5, max_length=2000)
    evidence: list[EvidenceItem] = Field(default_factory=list, max_length=30)


class SupportingEvidence(ApiModel):
    type: Literal["clause_text", "chunk", "document", "note"]
    ref: str | None = Field(default=None, max_length=200)
    note: str = Field(min_length=5, max_length=2000)


class MappingCreate(ApiModel):
    source_requirement_id: str = Field(min_length=36, max_length=36)
    target_framework_id: str = Field(min_length=2, max_length=32)
    target_requirement_id: str | None = Field(default=None, min_length=36, max_length=36)
    classification: Classification
    rationale: str = Field(max_length=5000)
    supporting_evidence: list[SupportingEvidence] = Field(default_factory=list, max_length=20)
    similarity_score: float | None = Field(default=None, ge=0, le=1)
    similarity_method: str | None = Field(default=None, max_length=40)


class RationaleRequest(ApiModel):
    source_requirement_id: str = Field(min_length=36, max_length=36)
    target_requirement_id: str = Field(min_length=36, max_length=36)


class MappingUpdate(ApiModel):
    classification: Classification | None = None
    rationale: str | None = Field(default=None, max_length=5000)
    supporting_evidence: list[SupportingEvidence] | None = Field(default=None, max_length=20)


class MappingReview(ApiModel):
    decision: Literal["approve", "reject"]
    note: str = Field(min_length=5, max_length=2000)
