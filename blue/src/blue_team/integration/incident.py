"""Incident v1.0 - the API-04 payload Blue sends to GRC (STD s.6.3, owner: Youssef).

The JSON Schema ``shared/contracts/schemas/incident.schema.json`` is the authoritative
contract; this Pydantic model mirrors it and adds the cross-field checks:

* ``approved_by`` is required when containment was executed on a tier 1-2 asset;
* a ``patched`` PoC retest needs ``control_check: passed``;
* every non-null MTT metric must equal its timestamp difference (within one second);
* ``revision`` goes up by one on every state change; GRC keeps the highest.

KPI definitions (ADR-008, must match Hamo's AAR):

* ``mttd_sec`` = ``detected_at - attack_started_at``  (time to detect)
* ``mttc_sec`` = ``contained_at - detected_at``       (time to contain)
* ``mttr_sec`` = ``resolved_at - detected_at``        (time to resolve / recover)
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_serializer, model_validator

from blue_team.events import UUID4_RE
from blue_team.timeutil import fmt_utc

UUID = Field(pattern=UUID4_RE.pattern)
MITRE = r"^T[0-9]{4}(\.[0-9]{3})?$"
ContainmentAction = Literal["block_ip", "isolate_host", "disable_user", "virtual_patch", "none"]
ContainmentStatus = Literal["not_required", "pending_approval", "executed", "simulated", "failed", "rolled_back"]


class TopFeature(BaseModel):
    model_config = ConfigDict(extra="forbid")
    feature: str = Field(min_length=1, max_length=64)
    value: float
    shap: float


class XaiExplanation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model: str = Field(min_length=1, max_length=64)
    score: float = Field(ge=0, le=1)
    top_features: list[TopFeature] = Field(min_length=1, max_length=10)
    summary: str = Field(min_length=1, max_length=1000)


class EvidenceLine(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: str = Field(min_length=1, max_length=64)
    source: str = Field(min_length=1, max_length=32)
    timestamp_utc: str
    raw_log: str = Field(max_length=400)


class AlertExplanation(BaseModel):
    """M06-03: why this alert fired, with the log lines that show it."""

    model_config = ConfigDict(extra="forbid")
    alert_id: str = Field(pattern=UUID4_RE.pattern)
    rule_id: str | None
    summary: str = Field(min_length=1, max_length=1000)
    evidence: list[EvidenceLine] = Field(max_length=8)
    evidence_count: int = Field(ge=0)


class PocRetest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    poc_id: str = Field(pattern=UUID4_RE.pattern)
    finding_id: str = Field(pattern=UUID4_RE.pattern)
    result: Literal["vulnerable", "patched", "inconclusive"]
    control_check: Literal["passed", "failed"]
    retested_at: datetime

    @model_validator(mode="after")
    def _patched_needs_control(self) -> PocRetest:
        if self.result == "patched" and self.control_check != "passed":
            raise ValueError("a 'patched' retest requires control_check 'passed' (STD s.5)")
        return self

    @field_serializer("retested_at")
    def _ser(self, v: datetime) -> str:
        return fmt_utc(v)


def _secs(a: datetime | None, b: datetime | None) -> int | None:
    if a is None or b is None:
        return None
    return max(0, int((b - a).total_seconds()))


class Incident(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    incident_id: str = Field(pattern=UUID4_RE.pattern)
    exercise_run_id: str = Field(pattern=UUID4_RE.pattern)
    asset_id: str = Field(pattern=UUID4_RE.pattern)
    revision: int = Field(ge=1)
    alert_ids: list[str] = Field(min_length=1)
    mitre_ids: list[str] = Field(min_length=1)
    xai_explanation: XaiExplanation
    containment_action: ContainmentAction
    containment_status: ContainmentStatus
    approved_by: str | None
    attack_started_at: datetime | None
    detected_at: datetime
    contained_at: datetime | None
    resolved_at: datetime | None
    mttd_sec: int | None = Field(ge=0)
    mttc_sec: int | None = Field(ge=0)
    mttr_sec: int | None = Field(ge=0)
    related_finding_ids: list[str]
    poc_retests: list[PocRetest]
    alert_explanations: list[AlertExplanation] | None = Field(default=None, max_length=20)
    recommendation_reason: str | None = Field(default=None, min_length=1, max_length=500)

    @field_serializer("attack_started_at", "detected_at", "contained_at", "resolved_at")
    def _ser_ts(self, v: datetime | None) -> str | None:
        return fmt_utc(v) if v is not None else None

    @model_validator(mode="after")
    def _cross_field(self) -> Incident:
        import re

        for i in self.alert_ids + self.related_finding_ids:
            if not UUID4_RE.match(i):
                raise ValueError(f"not a UUID v4: {i}")
        if len(set(self.mitre_ids)) != len(self.mitre_ids) or not all(re.match(MITRE, m) for m in self.mitre_ids):
            raise ValueError("mitre_ids must be unique MITRE technique IDs")
        for name, start, end in (("mttd_sec", self.attack_started_at, self.detected_at),
                                 ("mttc_sec", self.detected_at, self.contained_at),
                                 ("mttr_sec", self.detected_at, self.resolved_at)):
            value = getattr(self, name)
            expect = _secs(start, end)
            if value is not None and (expect is None or abs(value - expect) > 1):
                raise ValueError(f"{name}={value} does not match its timestamps ({expect})")
        if self.approved_by is not None and not re.match(r"^[a-z0-9][a-z0-9._-]{2,63}$", self.approved_by):
            raise ValueError("approved_by must be a synthetic analyst ID")
        return self

    def validate_tier_rule(self, tier: int) -> None:
        if self.containment_status == "executed" and tier in (1, 2) and not self.approved_by:
            raise ValueError("executed containment on a tier 1-2 asset needs approved_by (M07-02)")

    def payload(self) -> dict:
        data = self.model_dump(mode="json")
        for optional in ("alert_explanations", "recommendation_reason"):
            if data[optional] is None:  # optional in the shared contract
                del data[optional]
        return data


def kpis(attack_started_at: datetime | None, detected_at: datetime, contained_at: datetime | None,
         resolved_at: datetime | None) -> dict[str, int | None]:
    return {"mttd_sec": _secs(attack_started_at, detected_at),
            "mttc_sec": _secs(detected_at, contained_at),
            "mttr_sec": _secs(detected_at, resolved_at)}
