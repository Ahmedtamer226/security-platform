from __future__ import annotations

from pydantic import BaseModel, Field

from app.schemas.common import ApiModel


class ExerciseCreate(ApiModel):
    name: str = Field(min_length=3, max_length=100)


class ExerciseOut(BaseModel):
    exercise_run_id: str
    name: str
    status: str
    started_at: str
    ended_at: str | None = None
    aar_status: str | None = None
