from __future__ import annotations

from typing import Literal

from pydantic import Field

from app.schemas.common import ApiModel


class GenerateRequest(ApiModel):
    topic: str = Field(min_length=3, max_length=200)
    owner: str = Field(min_length=1, max_length=120)
    framework_ids: list[str] | None = Field(default=None, max_length=10)


class EditRequest(ApiModel):
    body: str = Field(min_length=1, max_length=50_000)
    change_note: str = Field(min_length=3, max_length=500)
    title: str | None = Field(default=None, min_length=1, max_length=200)
    owner: str | None = Field(default=None, min_length=1, max_length=120)


class DecisionRequest(ApiModel):
    decision: Literal["approve", "reject"]
    rationale: str = Field(min_length=10, max_length=2000)
