from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator

from app.schemas.common import ApiModel


class RiskUpdate(ApiModel):
    """Register edits that don't change the computed scores.

    Scores change only through evidence (findings, executed containments) and, from
    Phase 5, approved treatments. Risk acceptance is a CISO approval, not a status edit.
    """

    risk_owner: str | None = Field(default=None, min_length=1, max_length=120)
    existing_controls: list[str] | None = Field(default=None, max_length=20)
    status: Literal["open", "closed"] | None = None
    closure_reason: str | None = Field(default=None, min_length=5, max_length=500)

    @model_validator(mode="after")
    def _closing_needs_reason(self) -> RiskUpdate:
        if self.status == "closed" and not self.closure_reason:
            raise ValueError("closure_reason is required when closing a risk")
        for control in self.existing_controls or []:
            if not 1 <= len(control) <= 200:
                raise ValueError("each existing control must be 1-200 characters")
        return self


class MethodologySelect(ApiModel):
    methodology: str = Field(min_length=1, max_length=64)
