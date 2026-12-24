from __future__ import annotations

from pydantic import Field

from app.schemas.common import ApiModel


class HistoryTurn(ApiModel):
    question: str = Field(min_length=1, max_length=1000)
    answer: str = Field(min_length=0, max_length=4000)


class AskRequest(ApiModel):
    question: str = Field(min_length=3, max_length=1000)
    framework_ids: list[str] | None = Field(default=None, max_length=10)
    history: list[HistoryTurn] = Field(default_factory=list, max_length=10)
