from __future__ import annotations

from typing import Literal

from pydantic import Field

from app.schemas.common import ApiModel

ShortList = list[str]


class Requirement(ApiModel):
    framework_id: str = Field(min_length=2, max_length=32)
    reference: str = Field(min_length=1, max_length=120)  # clause/article or chunk id
    note: str = Field(default="", max_length=500)


class PrivacyStatus(ApiModel):
    regulation: Literal["GDPR", "EG-PDPL"]
    status: Literal["not_assessed", "compliant", "gaps", "not_applicable"]
    note: str = Field(default="", max_length=500)


class AIModelBase(ApiModel):
    name: str = Field(min_length=2, max_length=120)
    version: str = Field(min_length=1, max_length=64)
    team: Literal["red", "blue", "grc"]
    purpose: str = Field(min_length=5, max_length=2000)
    owner: str = Field(min_length=1, max_length=120)
    input_data_categories: ShortList = Field(default_factory=list, max_length=30)
    data_retention: str = Field(min_length=3, max_length=300)
    processing_location: str = Field(min_length=3, max_length=200)
    risks: ShortList = Field(default_factory=list, max_length=30)
    prompt_injection_controls: ShortList = Field(default_factory=list, max_length=30)
    security_controls: ShortList = Field(default_factory=list, max_length=30)
    evaluation_results: list[dict] = Field(default_factory=list, max_length=50)
    applicable_requirements: list[Requirement] = Field(default_factory=list, max_length=50)
    autonomy_privilege_limits: ShortList = Field(default_factory=list, max_length=30)
    data_minimisation: str = Field(default="", max_length=2000)
    privacy_compliance: list[PrivacyStatus] = Field(default_factory=list, max_length=5)


class AIModelCreate(AIModelBase):
    pass


class AIModelUpdate(ApiModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    version: str | None = Field(default=None, min_length=1, max_length=64)
    purpose: str | None = Field(default=None, min_length=5, max_length=2000)
    owner: str | None = Field(default=None, min_length=1, max_length=120)
    input_data_categories: ShortList | None = None
    data_retention: str | None = Field(default=None, min_length=3, max_length=300)
    processing_location: str | None = Field(default=None, min_length=3, max_length=200)
    risks: ShortList | None = None
    prompt_injection_controls: ShortList | None = None
    security_controls: ShortList | None = None
    evaluation_results: list[dict] | None = None
    applicable_requirements: list[Requirement] | None = None
    autonomy_privilege_limits: ShortList | None = None
    data_minimisation: str | None = Field(default=None, max_length=2000)
    privacy_compliance: list[PrivacyStatus] | None = None


class ReviewRequest(ApiModel):
    decision: Literal["approve", "reject", "retire"]
    notes: str = Field(min_length=10, max_length=2000)
