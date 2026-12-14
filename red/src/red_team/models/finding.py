"""Finding v1.0 - the API-03 request body (M04-04). LOCAL DRAFT.

Contract: ``shared/contracts/schemas/finding.schema.json`` (DRAFT pending the
three-member ``/shared/`` approval). Design: ``docs/adr/ADR-004-finding-v1-contract.md``.

Generated base models (STD s.10, ADR-004 D8): each class subclasses the class
generated from the schema (``platform_contracts.finding_schema``), so field names,
order and constraints come from the generated code. Red overrides only enums (Red
``StrEnum``s), IDs (``UuidV4``), ``detected_at`` (``UtcTimestamp``), ``verified``
(for the ``not_verified`` message) and nested fields, so they hold the Red classes.
``poc`` is the Red :class:`PocReplay`, not the generated ``VerifiedPoc``. The
schema's ``uniqueItems`` on ``stride`` is enforced by the generated model.

Besides the schema's shape rules, the validators enforce what JSON Schema cannot:

* cross-field rules of STD s.6.1: the PoC's IDs, vulnerability values and evidence
  equal the finding's; every chain step exists in the PoC;
* D1: the PoC is ``verified`` with result ``vulnerable``;
* D2: ``poc.replay.verified_at <= poc.created_at <= detected_at``;
* D4: ``cvss_score`` equals the CVSS 3.1 base score of ``cvss_vector``;
* D5: chain order 1..n, unique step IDs, following the PoC step order;
* D3: the closed ``sarif`` log has one run with one result whose ``ruleId`` is ``cwe``;
  Red-internal: its ``message.text`` is the ``title`` and its ``level`` follows D6.

The ``poc`` field is typed :class:`PocReplay`, never ``PocBase``: an unverified
``PocCandidate`` is rejected on every validation path (ADR-003 A1).
"""

from __future__ import annotations

from enum import StrEnum

from platform_contracts import finding_schema as gen
from pydantic import Field, StrictBool, field_validator, model_validator

from red_team.models.common import ContractModel, UtcTimestamp, UuidV4
from red_team.models.cvss31 import Severity, score_matches, severity
from red_team.models.poc import Evidence, PocReplay, ReplayResult, ReplayStatus

SARIF_VERSION = "2.1.0"
SEMVER_PATTERN = r"^\d+\.\d+\.\d+$"


class StrideCategory(StrEnum):
    """STD s.2 STRIDE values."""

    SPOOFING = "spoofing"
    TAMPERING = "tampering"
    REPUDIATION = "repudiation"
    INFORMATION_DISCLOSURE = "information_disclosure"
    DENIAL_OF_SERVICE = "denial_of_service"
    ELEVATION_OF_PRIVILEGE = "elevation_of_privilege"


class SarifLevel(StrEnum):
    """SARIF 2.1.0 ``result.level`` values."""

    NONE = "none"
    NOTE = "note"
    WARNING = "warning"
    ERROR = "error"


#: D6 (Red-internal): CVSS 3.1 band -> SARIF level.
SARIF_LEVEL: dict[Severity, SarifLevel] = {
    Severity.CRITICAL: SarifLevel.ERROR,
    Severity.HIGH: SarifLevel.ERROR,
    Severity.MEDIUM: SarifLevel.WARNING,
    Severity.LOW: SarifLevel.NOTE,
    Severity.NONE: SarifLevel.NONE,
}


def sarif_level(cvss_score: float) -> SarifLevel:
    """SARIF ``level`` for a CVSS 3.1 base score (D6)."""
    return SARIF_LEVEL[severity(cvss_score)]


# ---- D3: closed SARIF 2.1.0 log, exactly the STD s.6.1 structure ------------------------
# Field order is the serialization order; it matches the builder's output.


class SarifDriver(gen.SarifDriver, ContractModel):
    pass


class SarifTool(gen.SarifTool, ContractModel):
    driver: SarifDriver


class SarifMessage(gen.SarifMessage, ContractModel):
    pass


class SarifResult(gen.SarifResult, ContractModel):
    """The generated field keeps SARIF's wire name ``ruleId``; ``rule_id`` is the
    snake_case accessor. Only ``ruleId`` is accepted as input and written as output."""

    level: SarifLevel
    message: SarifMessage

    @property
    def rule_id(self) -> str:
        return self.ruleId

    @rule_id.setter
    def rule_id(self, value: str) -> None:
        self.ruleId = value  # validated: validate_assignment


class SarifRun(gen.SarifRun, ContractModel):
    tool: SarifTool
    results: list[SarifResult] = Field(min_length=1, max_length=1)


class SarifLog(gen.SarifLog, ContractModel):
    runs: list[SarifRun] = Field(min_length=1, max_length=1)

    @property
    def result(self) -> SarifResult:
        """The single result (STD s.6.1: exactly one run with exactly one result)."""
        return self.runs[0].results[0]


class ChainStep(gen.ChainStep, ContractModel):
    pass


class Finding(gen.Finding, ContractModel):
    finding_id: UuidV4
    exercise_run_id: UuidV4
    asset_id: UuidV4
    stride: list[StrideCategory] = Field(min_length=1, max_length=6)
    verified: StrictBool
    evidence: Evidence
    poc: PocReplay
    chain_steps: list[ChainStep] = Field(min_length=1, max_length=10)
    detected_at: UtcTimestamp
    sarif: SarifLog

    @field_validator("verified")
    @classmethod
    def _must_be_true(cls, v: bool) -> bool:
        if v is not True:
            raise ValueError("not_verified: a finding must have verified = true")
        return v

    @field_validator("cvss_score")
    @classmethod
    def _one_decimal(cls, v: float) -> float:
        if round(v, 1) != v:
            raise ValueError("cvss_score has one decimal place (CVSS 3.1)")
        return v

    @model_validator(mode="after")
    def _check_cross_field_rules(self) -> Finding:
        self._check_poc_matches()
        self._check_chain_steps()
        self._check_timestamps()
        if not score_matches(self.cvss_vector, self.cvss_score):
            raise ValueError("cvss_score does not equal the CVSS 3.1 base score of cvss_vector")
        self._check_sarif()
        return self

    def _check_poc_matches(self) -> None:
        poc = self.poc
        for name in ("finding_id", "asset_id", "exercise_run_id"):
            if getattr(poc, name) != getattr(self, name):
                raise ValueError(f"poc.{name} must equal the finding's {name}")
        vuln = poc.vulnerability
        for name in ("cwe", "mitre_attack_id", "cvss_vector", "cvss_score"):
            if getattr(vuln, name) != getattr(self, name):
                raise ValueError(f"{name} must equal poc.vulnerability.{name}")
        if self.evidence != poc.evidence:
            raise ValueError("evidence must equal poc.evidence")
        if poc.replay.status is not ReplayStatus.VERIFIED:
            raise ValueError("poc.replay.status must be 'verified'")
        if poc.replay.result is not ReplayResult.VULNERABLE:
            raise ValueError("poc.replay.result must be 'vulnerable'")

    def _check_chain_steps(self) -> None:
        index = {step.step_id: i for i, step in enumerate(self.poc.steps)}
        seen: set[str] = set()
        last = -1
        for expected_order, item in enumerate(self.chain_steps, start=1):
            if item.order != expected_order:
                raise ValueError("chain_steps order must run 1..n in array order")
            if item.poc_step_id in seen:
                raise ValueError(f"chain_steps: duplicate poc_step_id {item.poc_step_id!r}")
            seen.add(item.poc_step_id)
            if item.poc_step_id not in index:
                raise ValueError(f"chain_steps: {item.poc_step_id!r} is not a step of the poc")
            if index[item.poc_step_id] <= last:
                raise ValueError("chain_steps must follow the order of the poc steps")
            last = index[item.poc_step_id]

    def _check_sarif(self) -> None:
        result = self.sarif.result
        if result.rule_id != self.cwe:
            raise ValueError("sarif result ruleId must equal cwe")
        if result.message.text != self.title:
            raise ValueError("sarif result message.text must equal title")
        if result.level is not sarif_level(self.cvss_score):
            raise ValueError("sarif result level must follow the CVSS band of cvss_score (D6)")

    def _check_timestamps(self) -> None:
        verified_at = self.poc.replay.verified_at
        created_at = self.poc.created_at
        if not verified_at <= created_at <= self.detected_at:
            raise ValueError(
                "timestamps must satisfy poc.replay.verified_at <= poc.created_at <= detected_at"
            )
