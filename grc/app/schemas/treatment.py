from __future__ import annotations

from typing import Literal

from pydantic import Field

from app.schemas.common import ApiModel

DATE = r"^\d{4}-\d{2}-\d{2}$"
Strategy = Literal["mitigate", "transfer", "avoid", "accept"]


class TreatmentCreate(ApiModel):
    risk_id: str = Field(min_length=36, max_length=36)
    strategy: Strategy
    description: str = Field(min_length=5, max_length=2000)
    required_resources: list[str] = Field(default_factory=list, max_length=20)
    estimated_cost: int = Field(ge=0, le=100_000_000)
    expected_reduction: int = Field(ge=0, le=24)
    owner: str = Field(min_length=1, max_length=120)
    deadline: str = Field(pattern=DATE)
    rationale: str = Field(min_length=10, max_length=4000)
    mandatory: bool = False
    depends_on: list[str] = Field(default_factory=list, max_length=20)


class TreatmentUpdate(ApiModel):
    description: str | None = Field(default=None, min_length=5, max_length=2000)
    required_resources: list[str] | None = Field(default=None, max_length=20)
    estimated_cost: int | None = Field(default=None, ge=0, le=100_000_000)
    expected_reduction: int | None = Field(default=None, ge=1, le=24)
    owner: str | None = Field(default=None, min_length=1, max_length=120)
    deadline: str | None = Field(default=None, pattern=DATE)
    rationale: str | None = Field(default=None, min_length=10, max_length=4000)
    mandatory: bool | None = None
    depends_on: list[str] | None = Field(default=None, max_length=20)
    status: Literal["proposed", "planned", "in_progress", "completed", "cancelled"] | None = None
    completion_evidence: str | None = Field(default=None, min_length=10, max_length=2000)


class OptimizeRequest(ApiModel):
    budget: int = Field(ge=0, le=1_000_000_000)
    treatment_ids: list[str] | None = Field(default=None, max_length=200)
    apply: bool = False  # mark the selected proposed plans as planned


class PolicyExceptionCreate(ApiModel):
    policy_id: str = Field(min_length=36, max_length=36)
    title: str = Field(min_length=5, max_length=200)
    justification: str = Field(min_length=20, max_length=4000)
    valid_until: str = Field(pattern=DATE)


class Decision(ApiModel):
    decision: Literal["approve", "reject"]
    rationale: str = Field(min_length=20, max_length=4000)
    password: str = Field(min_length=1, max_length=256, repr=False)  # step-up confirmation


class Withdrawal(ApiModel):
    note: str = Field(min_length=5, max_length=1000)
