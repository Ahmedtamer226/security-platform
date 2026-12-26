"""PoC Replay object v1.0 - carried inside every verified Finding (M04-02/03/04).

Contract: ``shared/contracts/schemas/poc_replay.schema.json`` (Shared Technical
Standards v1.0, section 6.2). Design notes: ``docs/adr/ADR-003-poc-v1-alignment.md``.

Blue Team (M07-04) replays this exact object after a virtual patch, so it must
be machine-decidable with no human reading logs. Every field is required;
optional values are present as ``null``. The validators below enforce the
rules a JSON Schema alone cannot express:

* steps are ordered; ``depends_on`` may only point to *earlier* steps, so the
  step graph can never contain a cycle;
* a ``{{sN.name}}`` placeholder in a step must name a step listed in that
  step's ``depends_on`` which extracts ``name``; in the control check it must
  name a step that extracts ``name``. A PoC never carries a live token;
* assertions are structured and reference existing steps;
* ``vulnerable`` and ``patched`` are only legal when the control check passed
  (shared Red/Blue outcome rule) - a WAF block or a dead container is never
  "patched";
* the verifier must match the evidence type (e.g. ``dom_execution`` can only
  come from ``playwright``), so evidence cannot be relabelled;
* ``cvss_score`` has one decimal place (A3: model + GRC, not the schema).

Only verified PoCs cross a service boundary (A1). Unverified candidates are
Red-internal and use :class:`PocCandidate`, a sibling of :class:`PocReplay` (both
derive from :class:`PocBase`), which the shared schema rejects.

Generated base models (STD s.10, ADR-004 D8): each contract class subclasses the
class generated from the schema (``platform_contracts.poc_replay_schema``), so
field names, order and constraints come from the generated code. Red overrides
only enums (Red ``StrEnum``s, checked against the generated enums), IDs
(``UuidV4``), timestamps (``UtcTimestamp``), nested fields (so they hold the Red
subclasses) and ``headers`` (a plain dict, validated by the generated ``Headers``
model and then by the stricter Red rule). :class:`PocReplay` also subclasses the
generated ``PocReplay``. :class:`PocBase`, :class:`PocCandidate` and
:class:`CandidateReplay` are Red-internal, so they do not derive from generated
classes; ``tests/contract/test_generated_models.py`` keeps their fields in step.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterator
from enum import StrEnum
from typing import Any, Literal
from urllib.parse import urlsplit

from platform_contracts import poc_replay_schema as gen
from pydantic import Field, field_validator, model_validator

from red_team.models.common import ContractModel, UtcTimestamp, UuidV4

#: Headers whose values are secrets and must therefore be placeholders.
SENSITIVE_HEADERS = frozenset(
    {"authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token"}
)
#: ``{{<step_id>.<extract_name>}}`` (Shared Technical Standards v1.0, s.5 and s.6.2).
PLACEHOLDER_PATTERN = r"\{\{(s(?:[1-9]|10))\.([A-Za-z_][A-Za-z0-9_]*)\}\}"
PLACEHOLDER_RE = re.compile(PLACEHOLDER_PATTERN)
_PH = r"\{\{s(?:[1-9]|10)\.[A-Za-z_][A-Za-z0-9_]*\}\}"
#: A secret header value: an optional auth prefix, then placeholders only (A2: no REDACTED).
SAFE_SECRET_VALUE_RE = re.compile(
    rf"^(?:(?:Bearer|Basic|Token)[ \t]+)?{_PH}(?:[ \t]*;[ \t]*[A-Za-z0-9_\-]+={_PH})*$"
)
#: ADR-005 §6 (session_fixation): the one literal, non-extracted cookie value a step
#: may carry -- an attacker-*planted* id, not an extracted secret, so it cannot be a
#: placeholder. A fixed marker prefix (never a plausible real session token) keeps it
#: auditable; ``PocBase`` (below) still refuses it unless evidence.type is exactly
#: ``session_fixation``, so no other PoC can slip a literal cookie past this.
_FIXATION_PLANT = r"[A-Za-z0-9_.\-]+=fixation-plant-[A-Za-z0-9_\-]{8,64}"
FIXATION_COOKIE_RE = re.compile(rf"^{_FIXATION_PLANT}$")
#: Cookie header form: ``name={{s1.token}}; other={{s1.csrf}}``, or a planted fixation
#: cookie. Kept identical to the schema's pattern (a test checks this verbatim).
SAFE_COOKIE_VALUE_RE = re.compile(
    rf"^(?:[A-Za-z0-9_\-]+={_PH}(?:[ \t]*;[ \t]*[A-Za-z0-9_\-]+={_PH})*|{_FIXATION_PLANT})$"
)


class PocMethod(StrEnum):
    """PoC request methods (s.6.2). Narrower than the ASM's methods: no HEAD/OPTIONS."""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"


class VulnCategory(StrEnum):
    """The four offensive domains of M02-02..M02-05."""

    WEB = "web"
    BUSINESS_LOGIC = "business_logic"
    LLM = "llm"
    API_MOBILE = "api_mobile"


class SessionType(StrEnum):
    JWT = "jwt"
    COOKIE = "cookie"
    BASIC = "basic"
    NONE = "none"


class EvidenceType(StrEnum):
    DOM_EXECUTION = "dom_execution"
    TIMING_DIFF = "timing_diff"
    OOB_CALLBACK = "oob_callback"
    CROSS_ACCOUNT = "cross_account"
    STATE_CHANGE = "state_change"
    PROMPT_LEAK = "prompt_leak"
    #: ADR-005 gap 5 (M02-02 boolean-based blind SQLi): a cross-step content relation
    #: (true-predicate matches a benign baseline, false-predicate diverges), not a
    #: single-response signature and not a timing change.
    BOOLEAN_DIFF = "boolean_diff"
    #: ADR-005 gap 6 (M02-02 session fixation/hijacking): a planted pre-login session
    #: id is still the authenticated session after login (no rotating ``Set-Cookie``).
    SESSION_FIXATION = "session_fixation"


class Verifier(StrEnum):
    PLAYWRIGHT = "playwright"
    RESPONSE_DIFF = "response_diff"
    OOB_LISTENER = "oob_listener"
    TWO_ACCOUNT = "two_account"
    STATE_CHECK = "state_check"
    OUTPUT_INSPECTION = "output_inspection"
    #: ADR-005 gap 6: reads the session cookie the replay recorded (probe-style).
    SESSION_CHECK = "session_check"


#: Verification criteria table (team plan p.13): which verifier may produce
#: which evidence. Used by the PoC validator and later by M04-03.
EVIDENCE_VERIFIER: dict[EvidenceType, Verifier] = {
    EvidenceType.DOM_EXECUTION: Verifier.PLAYWRIGHT,
    EvidenceType.TIMING_DIFF: Verifier.RESPONSE_DIFF,
    EvidenceType.OOB_CALLBACK: Verifier.OOB_LISTENER,
    EvidenceType.CROSS_ACCOUNT: Verifier.TWO_ACCOUNT,
    EvidenceType.STATE_CHANGE: Verifier.STATE_CHECK,
    EvidenceType.PROMPT_LEAK: Verifier.OUTPUT_INSPECTION,
    # ADR-005 §5: boolean-based blind SQLi shares response_diff's provenance with
    # timing-based blind SQLi -- both are "compare this response to a benign
    # baseline", one on content, one on elapsed time.
    EvidenceType.BOOLEAN_DIFF: Verifier.RESPONSE_DIFF,
    EvidenceType.SESSION_FIXATION: Verifier.SESSION_CHECK,
}


class ReplayStatus(StrEnum):
    VERIFIED = "verified"
    UNVERIFIED = "unverified"


class ReplayResult(StrEnum):
    VULNERABLE = "vulnerable"
    PATCHED = "patched"
    INCONCLUSIVE = "inconclusive"


class CheckResult(StrEnum):
    PASSED = "passed"
    FAILED = "failed"


class AssertionSubject(StrEnum):
    STATUS = "status"
    BODY_CONTAINS = "body_contains"
    JSON_PATH_VALUE = "json_path_value"
    EVIDENCE_OBSERVED = "evidence_observed"
    ELAPSED_MS = "elapsed_ms"


class AssertionOp(StrEnum):
    EQ = "eq"
    NE = "ne"
    GT = "gt"
    LT = "lt"
    CONTAINS = "contains"
    NOT_CONTAINS = "not_contains"


# ---- building blocks --------------------------------------------------------


#: C0 controls except horizontal tab (RFC 9110 field values allow HTAB), plus DEL.
_HEADER_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def _check_sensitive_headers(headers: dict[str, str]) -> dict[str, str]:
    """Secret-bearing header values must be placeholders, matched over the whole string.

    The Red rule runs first, for its specific messages and for what the schema
    pattern lets through; the generated ``Headers`` model (the schema's
    ``patternProperties``) then runs too:

    * ``fullmatch``, not ``match``: with ``match`` the patterns' ``$`` also
      matches before a trailing newline.
    * Control characters (CR, LF, ...) are refused outright, before the pattern.
    """
    for name, value in headers.items():
        lname = name.lower()
        if lname not in SENSITIVE_HEADERS:
            continue
        if _HEADER_CONTROL_CHAR_RE.search(value):
            raise ValueError(f"header {name!r} must not contain control characters (CR, LF, ...)")
        pattern = SAFE_COOKIE_VALUE_RE if lname == "cookie" else SAFE_SECRET_VALUE_RE
        if pattern.fullmatch(value) is None:
            raise ValueError(
                f"header {name!r} must use a {{{{sN.name}}}} placeholder, never a live secret"
            )
        # A planted fixation cookie passed the pattern above; PocBase's cross-field
        # check still refuses it unless evidence.type is exactly session_fixation.
    gen.Headers.model_validate(headers)
    return headers


class Vulnerability(gen.Vulnerability, ContractModel):
    category: VulnCategory

    @field_validator("cvss_score")
    @classmethod
    def _one_decimal(cls, v: float) -> float:
        if round(v, 1) != v:
            raise ValueError("cvss_score has one decimal place (CVSS 3.1)")
        return v


class PocAuth(gen.PocAuth, ContractModel):
    session_type: SessionType

    @model_validator(mode="after")
    def _login_step_when_required(self) -> PocAuth:
        if self.required and self.login_step is None:
            raise ValueError("auth.login_step is required when auth.required is true")
        if not self.required and self.login_step is not None:
            raise ValueError("auth.login_step must be null when auth.required is false")
        return self


class Expected(gen.Expected, ContractModel):
    pass


class ControlExpected(gen.ControlExpected, ContractModel):
    """The control check's expected response: status plus an optional body marker."""


class PocStep(gen.PocStep, ContractModel):
    #: ``extract``: values for later ``{{sN.name}}`` placeholders; ``{}`` when none.
    method: PocMethod
    headers: dict[str, str]
    expected: Expected

    @field_validator("headers")
    @classmethod
    def _headers_safe(cls, v: dict[str, str]) -> dict[str, str]:
        return _check_sensitive_headers(v)


class Evidence(gen.Evidence, ContractModel):
    #: ``artifact_ref``: relative path inside the run's artifact store; never absolute,
    #: never "..". The pattern's first-char class excludes "/" and ":" so absolute and
    #: drive paths fail; the schema's ``not`` rule on ".." is enforced below.
    type: EvidenceType

    @field_validator("artifact_ref")
    @classmethod
    def _no_traversal(cls, v: str | None) -> str | None:
        if v is not None and ".." in v:
            raise ValueError("artifact_ref must not contain '..'")
        return v


class Assertion(gen.Assertion, ContractModel):
    """A machine-decidable check on one step's outcome (s.6.2).

    ``value`` keeps the generated type ``StrictBool | StrictInt | StrictFloat |
    StrictStr`` (a generator type override): ``1`` stays an integer, ``1.0`` a float.
    """

    subject: AssertionSubject
    op: AssertionOp

    @model_validator(mode="after")
    def _json_path_only_for_json_path_value(self) -> Assertion:
        if self.subject is AssertionSubject.JSON_PATH_VALUE:
            if self.json_path is None:
                raise ValueError("assertion json_path is required for subject json_path_value")
        elif self.json_path is not None:
            raise ValueError(f"assertion json_path must be null for subject {self.subject.value}")
        return self


class Assertions(gen.Assertions, ContractModel):
    success: list[Assertion] = Field(min_length=1)
    failure: list[Assertion]


class BenignRequest(gen.BenignRequest, ContractModel):
    method: PocMethod
    headers: dict[str, str]

    @field_validator("headers")
    @classmethod
    def _headers_safe(cls, v: dict[str, str]) -> dict[str, str]:
        return _check_sensitive_headers(v)


class ControlCheck(gen.ControlCheck, ContractModel):
    benign_request: BenignRequest
    expected: ControlExpected
    result: CheckResult

    @model_validator(mode="after")
    def _passed_means_healthy(self) -> ControlCheck:
        if self.result is CheckResult.PASSED and not (
            self.auth_validated and self.target_reachable
        ):
            raise ValueError(
                "control_check.result=passed requires auth_validated and target_reachable"
            )
        return self


def _check_outcome_rule(result: ReplayResult | None, control_check: CheckResult) -> None:
    """vulnerable/patched need a passing control check; everything else is inconclusive."""
    if result in (ReplayResult.VULNERABLE, ReplayResult.PATCHED) and (
        control_check is not CheckResult.PASSED
    ):
        raise ValueError(
            f"replay.result={result.value} requires control_check=passed (else inconclusive)"
        )


class Replay(gen.Replay, ContractModel):
    status: ReplayStatus
    result: ReplayResult
    control_check: CheckResult
    verified_at: UtcTimestamp
    verifier: Verifier

    @model_validator(mode="after")
    def _outcome_rule(self) -> Replay:
        _check_outcome_rule(self.result, self.control_check)
        return self


class CandidateReplay(ContractModel):
    """Red-internal replay state of an unverified candidate (A1); never exported."""

    status: Literal[ReplayStatus.UNVERIFIED]
    result: ReplayResult | None
    control_check: CheckResult
    verified_at: UtcTimestamp | None
    verifier: Verifier | None

    @model_validator(mode="after")
    def _outcome_rule(self) -> CandidateReplay:
        _check_outcome_rule(self.result, self.control_check)
        return self


# ---- the PoC object ---------------------------------------------------------


class PocBase(ContractModel):
    """Fields and cross-field rules shared by :class:`PocReplay` and :class:`PocCandidate`.

    Not a contract type by itself and never instantiated directly. The two concrete
    models are *siblings*, not parent and child, so an unverified candidate is never
    "a PocReplay": ``isinstance`` is false, and a ``PocReplay``-typed field in another
    model rejects a candidate object (A1).
    """

    schema_version: Literal["1.0"]
    poc_id: UuidV4
    finding_id: UuidV4
    asset_id: UuidV4
    exercise_run_id: UuidV4
    vulnerability: Vulnerability
    auth: PocAuth
    steps: list[PocStep] = Field(min_length=1, max_length=10)
    evidence: Evidence
    assertions: Assertions
    control_check: ControlCheck
    #: Narrowed by each concrete model; declared here so the field keeps its place
    #: in the JSON output (between ``control_check`` and ``created_at``).
    replay: Replay | CandidateReplay
    created_at: UtcTimestamp

    def model_post_init(self, context: Any, /) -> None:
        if type(self) is PocBase:
            raise TypeError("PocBase is abstract: use PocReplay or PocCandidate")

    @model_validator(mode="after")
    def _check_cross_field_rules(self) -> PocBase:
        seen: dict[str, PocStep] = {}
        for step in self.steps:
            if step.step_id in seen:
                raise ValueError(f"duplicate step_id {step.step_id!r}")
            for dep in step.depends_on:
                if dep not in seen:
                    raise ValueError(
                        f"step {step.step_id!r} depends on {dep!r}, which is not an earlier step"
                    )
            allowed = {dep: seen[dep] for dep in step.depends_on}
            _check_placeholders(
                step.step_id, _strings(step.url, step.headers, step.body), allowed, "depends_on"
            )
            if (self.evidence.type is not EvidenceType.SESSION_FIXATION
                    and any(FIXATION_COOKIE_RE.fullmatch(v) for k, v in step.headers.items()
                            if k.lower() == "cookie")):
                raise ValueError(
                    f"step {step.step_id!r}: a planted fixation cookie is only allowed when "
                    "evidence.type is session_fixation"
                )
            seen[step.step_id] = step

        if self.auth.login_step and self.auth.login_step not in seen:
            raise ValueError(f"auth.login_step {self.auth.login_step!r} is not a step")

        br = self.control_check.benign_request
        _check_placeholders("control_check", _strings(br.url, br.headers, None), seen, "steps")

        for kind, items in (
            ("success", self.assertions.success),
            ("failure", self.assertions.failure),
        ):
            for a in items:
                if a.step_id not in seen:
                    raise ValueError(f"assertions.{kind}: step {a.step_id!r} is not a step")

        if self.replay.control_check is not self.control_check.result:
            raise ValueError("replay.control_check must equal control_check.result")

        if self.replay.verifier is not None:
            required = EVIDENCE_VERIFIER[self.evidence.type]
            if self.replay.verifier is not required:
                raise ValueError(
                    f"evidence.type={self.evidence.type.value} must be verified by "
                    f"{required.value}, not {self.replay.verifier.value}"
                )
        return self

    def request_urls(self) -> Iterator[str]:
        """Every URL a replay would request: each step, then the benign request."""
        for step in self.steps:
            yield step.url
        yield self.control_check.benign_request.url

    def hosts_outside(self, allowed_hosts: Collection[str]) -> list[str]:
        """Hostnames of :meth:`request_urls` that are not in ``scope.yaml`` (s.6.2 URL rule).

        A config-only check with no DNS: pass ``ScopeConfig.allowed_hosts``. The
        replay library still runs the full scope guard before any request.
        """
        allowed = {h.lower() for h in allowed_hosts}
        outside = []
        for url in self.request_urls():
            host = (urlsplit(url).hostname or "").lower()
            if host not in allowed and host not in outside:
                outside.append(host)
        return outside


class PocReplay(PocBase, gen.PocReplay):
    """The shared PoC v1.0 contract, exactly as GRC stores it and Blue replays it.

    Also a subclass of the generated ``PocReplay``; the Red field types of
    :class:`PocBase` take precedence over the generated ones.
    """

    replay: Replay

    @property
    def is_exportable(self) -> bool:
        """M04-03 hook: only PoCs verified at creation may be exported to API-03."""
        return self.replay.status is ReplayStatus.VERIFIED


class PocCandidate(PocBase):
    """Red-internal unverified candidate (A1). Same shape, but the replay may be
    incomplete and the status is always ``unverified``. A sibling of
    :class:`PocReplay`, never a subtype; the shared schema rejects it too, so it can
    never be posted inside a Finding."""

    replay: CandidateReplay

    @property
    def is_exportable(self) -> bool:
        return False


def _strings(url: str, headers: dict[str, str], body: Any) -> Iterator[str]:
    """Every string a placeholder may appear in: url, header values, body strings."""
    yield url
    yield from headers.values()
    stack = [body]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _check_placeholders(
    where: str, texts: Iterator[str], allowed: dict[str, PocStep], scope: str
) -> None:
    """Each ``{{sN.name}}`` must name an allowed step that extracts ``name``."""
    for text in texts:
        for ref, name in PLACEHOLDER_RE.findall(text):
            src = allowed.get(ref)
            if src is None:
                raise ValueError(
                    f"{where}: placeholder {{{{{ref}.{name}}}}} names {ref!r}, "
                    f"which is not in its {scope}"
                )
            if name not in src.extract:
                raise ValueError(
                    f"{where}: placeholder {{{{{ref}.{name}}}}} - step {ref!r} "
                    f"does not extract {name!r}"
                )
