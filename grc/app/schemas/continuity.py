from __future__ import annotations

from typing import Literal

from pydantic import Field

from app.schemas.common import ApiModel

TIMESTAMP = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$"


class ImpactRatings(ApiModel):
    financial: int = Field(ge=1, le=5)
    operational: int = Field(ge=1, le=5)
    legal_regulatory: int = Field(ge=1, le=5)
    reputational: int = Field(ge=1, le=5)
    safety: int = Field(ge=1, le=5)


class BIACreate(ApiModel):
    process_name: str = Field(min_length=3, max_length=150)
    description: str = Field(min_length=5, max_length=4000)
    process_owner: str = Field(min_length=1, max_length=120)
    asset_ids: list[str] = Field(default_factory=list, max_length=50)
    # Range checks and RTO + WRT <= MTD are enforced in bia_rules (one place, one message)
    mtd_minutes: int
    rto_minutes: int
    wrt_minutes: int
    rpo_minutes: int
    impact_ratings: ImpactRatings


class BIAUpdate(ApiModel):
    process_name: str | None = Field(default=None, min_length=3, max_length=150)
    description: str | None = Field(default=None, min_length=5, max_length=4000)
    process_owner: str | None = Field(default=None, min_length=1, max_length=120)
    asset_ids: list[str] | None = Field(default=None, max_length=50)
    mtd_minutes: int | None = None
    rto_minutes: int | None = None
    wrt_minutes: int | None = None
    rpo_minutes: int | None = None
    impact_ratings: ImpactRatings | None = None
    change_note: str = Field(min_length=3, max_length=500)


class Submission(ApiModel):
    justification: str = Field(min_length=10, max_length=4000)


class MemberCreate(ApiModel):
    display_name: str = Field(min_length=2, max_length=120)
    username: str | None = Field(default=None, min_length=3, max_length=64)
    role: Literal[
        "incident_commander",
        "lead_analyst",
        "analyst",
        "forensics",
        "communications",
        "legal",
        "it_operations",
        "management",
    ]
    responsibilities: list[str] = Field(default_factory=list, max_length=20)
    escalation_level: int = Field(ge=1, le=3)
    contact: str = Field(min_length=2, max_length=120)


class MemberUpdate(ApiModel):
    display_name: str | None = Field(default=None, min_length=2, max_length=120)
    username: str | None = Field(default=None, min_length=3, max_length=64)
    responsibilities: list[str] | None = Field(default=None, max_length=20)
    escalation_level: int | None = Field(default=None, ge=1, le=3)
    contact: str | None = Field(default=None, min_length=2, max_length=120)
    active: bool | None = None


class AssignmentCreate(ApiModel):
    incident_id: str = Field(min_length=36, max_length=36)
    member_id: str = Field(min_length=36, max_length=36)
    role_in_incident: str | None = Field(default=None, min_length=3, max_length=32)
    escalation_level: int | None = Field(default=None, ge=1, le=3)


class AssignmentUpdate(ApiModel):
    response_status: (
        Literal["assigned", "acknowledged", "investigating", "containing", "recovering", "closed"]
        | None
    ) = None
    note: str | None = Field(default=None, min_length=2, max_length=2000)
    escalation_level: int | None = Field(default=None, ge=1, le=3)


class BreachCreate(ApiModel):
    title: str = Field(min_length=5, max_length=200)
    incident_id: str | None = Field(default=None, min_length=36, max_length=36)
    jurisdiction: str = Field(min_length=2, max_length=80)
    regulation: Literal["GDPR", "EG-PDPL"]
    discovered_at: str = Field(pattern=TIMESTAMP)
    aware_at: str = Field(pattern=TIMESTAMP)
    personal_data_involved: bool
    risk_to_individuals: Literal["unlikely", "likely", "high"]
    responsible: str = Field(min_length=1, max_length=120)


class BreachNotified(ApiModel):
    notified_at: str = Field(pattern=TIMESTAMP)
    authority_reference: str = Field(min_length=3, max_length=120)


class BreachDetermination(ApiModel):
    rationale: str = Field(min_length=20, max_length=4000)


class BreachRuleConfig(ApiModel):
    deadline_hours: int = Field(ge=1, le=24 * 30)
    authority: str = Field(min_length=3, max_length=200)
    trigger: str = Field(min_length=10, max_length=2000)
    citation: str = Field(min_length=3, max_length=200)
    citation_chunk_id: str = Field(min_length=36, max_length=36)


class AARGenerate(ApiModel):
    exercise_run_id: str = Field(min_length=36, max_length=36)


class Lessons(ApiModel):
    lessons_learned: list[str] = Field(min_length=1, max_length=30)
