"""API-03 Finding and PoC replay object, schema_version 1.0.

Field-level rules follow Shared Technical Standards §6.1-6.2. Cross-field rules (IDs
must match, chain steps must reference PoC steps, ...) live in
app.modules.gateway.validation so they can return a precise JSON Pointer.

NOTE: the authoritative source is /shared/contracts/*.json. When that folder exists in
the repo, regenerate these with datamodel-code-generator and diff against this file.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field, field_validator

from app.schemas.common import (
    CvssVector,
    Cwe,
    MitreId,
    StepId,
    StrictModel,
    UtcTimestamp,
    Uuid4,
)

Stride = Literal[
    "spoofing",
    "tampering",
    "repudiation",
    "information_disclosure",
    "denial_of_service",
    "elevation_of_privilege",
]
EvidenceType = Literal[
    "dom_execution", "timing_diff", "oob_callback", "cross_account", "state_change",
    "prompt_leak", "boolean_diff", "session_fixation",  # ADR-005 §5/§6 (accepted 2026-12-26)
]
HttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


def _check_cvss_score(value: float) -> float:
    if not 0.0 <= value <= 10.0:
        raise ValueError("cvss_score must be between 0.0 and 10.0")
    if round(value, 1) != value:
        raise ValueError("cvss_score must have at most one decimal place")
    return value


class Evidence(StrictModel):
    type: EvidenceType
    detail: str = Field(min_length=1, max_length=1000)
    artifact_ref: str | None = Field(max_length=500)


class Vulnerability(StrictModel):
    category: Literal["web", "business_logic", "llm", "api_mobile"]
    name: str = Field(min_length=1, max_length=120)
    cwe: Cwe
    mitre_attack_id: MitreId
    cvss_vector: CvssVector
    cvss_score: float

    _score = field_validator("cvss_score")(_check_cvss_score)


class PocAuth(StrictModel):
    required: bool
    login_step: StepId | None
    session_type: Literal["jwt", "cookie", "basic", "none"]


class PocStep(StrictModel):
    step_id: StepId
    depends_on: list[StepId]
    method: HttpMethod
    url: str = Field(min_length=1, max_length=2048)
    headers: dict[str, str]
    body: Any
    timeout_ms: int = Field(ge=100, le=30000)
    expected: dict[str, Any]
    extract: dict[str, str] | None


class Assertion(StrictModel):
    step_id: StepId
    subject: Literal[
        "status", "body_contains", "json_path_value", "evidence_observed", "elapsed_ms"
    ]
    op: Literal["eq", "ne", "gt", "lt", "contains", "not_contains"]
    value: Any
    json_path: str | None


class Assertions(StrictModel):
    success: list[Assertion] = Field(min_length=1)
    failure: list[Assertion]


class BenignRequest(StrictModel):
    method: HttpMethod
    url: str = Field(min_length=1, max_length=2048)
    headers: dict[str, str]


class ControlCheck(StrictModel):
    benign_request: BenignRequest
    expected: dict[str, Any]
    auth_validated: bool
    target_reachable: bool
    timeout_ms: int = Field(ge=100, le=30000)
    result: Literal["passed", "failed"]


class Replay(StrictModel):
    status: Literal["verified", "unverified"]
    result: Literal["vulnerable", "patched", "inconclusive"]
    control_check: Literal["passed", "failed"]
    verified_at: UtcTimestamp | None
    verifier: str = Field(min_length=1, max_length=64)


class Poc(StrictModel):
    schema_version: Literal["1.0"]
    poc_id: Uuid4
    finding_id: Uuid4
    asset_id: Uuid4
    exercise_run_id: Uuid4
    vulnerability: Vulnerability
    auth: PocAuth
    steps: list[PocStep] = Field(min_length=1, max_length=10)
    evidence: Evidence
    assertions: Assertions
    control_check: ControlCheck
    replay: Replay
    created_at: UtcTimestamp


class ChainStep(StrictModel):
    order: int = Field(ge=1, le=10)
    poc_step_id: StepId
    # Always present; null when a step has no technique of its own (ADR-004, the
    # Finding v1.0 contract in /shared/contracts/schemas/finding.schema.json).
    mitre_attack_id: MitreId | None
    description: str = Field(min_length=1, max_length=500)


class FindingIn(StrictModel):
    schema_version: Literal["1.0"]
    finding_id: Uuid4
    exercise_run_id: Uuid4
    asset_id: Uuid4
    title: str = Field(min_length=5, max_length=200)
    cwe: Cwe
    stride: list[Stride] = Field(min_length=1, max_length=6)
    mitre_attack_id: MitreId
    cvss_vector: CvssVector
    cvss_score: float
    # Literal[True]: anything other than JSON `true` fails here; the error handler turns a
    # failure on this field into 422 `not_verified` (SRS M01-04).
    verified: Literal[True]
    evidence: Evidence
    poc: Poc
    chain_steps: list[ChainStep] = Field(min_length=1, max_length=10)
    detected_at: UtcTimestamp
    sarif: dict[str, Any]

    _score = field_validator("cvss_score")(_check_cvss_score)

    @field_validator("stride")
    @classmethod
    def _unique_stride(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("stride values must be unique")
        return value


class FindingAccepted(StrictModel):
    finding_id: str
    exercise_run_id: str
    status: Literal["accepted", "duplicate"]
    inherent_risk_updated: bool
