"""API-04 Incident, schema_version 1.0 (Shared Technical Standards §6.3)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field, field_validator

from app.schemas.common import MitreId, StrictModel, UtcTimestamp, Uuid4

ContainmentAction = Literal["block_ip", "isolate_host", "disable_user", "virtual_patch", "none"]
ContainmentStatus = Literal["not_required", "pending_approval", "executed", "failed", "rolled_back"]


class XaiExplanation(StrictModel):
    model: str = Field(min_length=1, max_length=120)
    score: float = Field(ge=0.0, le=1.0)
    # The standard fixes the count (1-10) but not the item shape. We accept a feature name
    # or a small object (e.g. {"feature": "...", "contribution": 0.4}) until Youssef's
    # schema is merged. TEAM CONFIRMATION NEEDED.
    top_features: list[str | dict[str, Any]] = Field(min_length=1, max_length=10)
    summary: str = Field(min_length=1, max_length=1000)


class PocRetest(StrictModel):
    poc_id: Uuid4
    finding_id: Uuid4
    result: Literal["vulnerable", "patched", "inconclusive"]
    control_check: Literal["passed", "failed"]
    retested_at: UtcTimestamp


def _unique(values: list[str], name: str) -> list[str]:
    if len(set(values)) != len(values):
        raise ValueError(f"{name} values must be unique")
    return values


class IncidentIn(StrictModel):
    schema_version: Literal["1.0"]
    incident_id: Uuid4
    exercise_run_id: Uuid4
    asset_id: Uuid4
    revision: int = Field(ge=1)
    alert_ids: list[Uuid4] = Field(min_length=1)
    mitre_ids: list[MitreId] = Field(min_length=1)
    xai_explanation: XaiExplanation
    containment_action: ContainmentAction
    containment_status: ContainmentStatus
    approved_by: str | None = Field(min_length=1, max_length=64)
    attack_started_at: UtcTimestamp | None
    detected_at: UtcTimestamp
    contained_at: UtcTimestamp | None
    resolved_at: UtcTimestamp | None
    mttd_sec: int | None = Field(ge=0)
    mttc_sec: int | None = Field(ge=0)
    mttr_sec: int | None = Field(ge=0)
    related_finding_ids: list[Uuid4]
    poc_retests: list[PocRetest]

    @field_validator("alert_ids")
    @classmethod
    def _unique_alerts(cls, value: list[str]) -> list[str]:
        return _unique(value, "alert_ids")

    @field_validator("mitre_ids")
    @classmethod
    def _unique_mitre(cls, value: list[str]) -> list[str]:
        return _unique(value, "mitre_ids")

    @field_validator("related_finding_ids")
    @classmethod
    def _unique_related(cls, value: list[str]) -> list[str]:
        return _unique(value, "related_finding_ids")


class IncidentAccepted(StrictModel):
    incident_id: str
    exercise_run_id: str
    revision: int
    status: Literal["accepted", "updated", "duplicate", "stale"]
    residual_risk_updated: bool
