"""M02-03 business logic & access-control probing engine (SRS M02-03, P1).

"Detect flaws where syntax is valid but business rules fail: horizontal/vertical IDORs,
hidden price/role parameter tampering, multi-step workflow skipping, and privilege
escalation."

Detection logic only: it plugs into the :mod:`~red_team.orchestrator.engine` harness, so
the loop governor, the scope guard, memory and the R1 verify-then-promote gate all apply
without this module re-implementing them. Every flaw it reports is expressed as a
:class:`~red_team.models.poc.PocCandidate`; the harness replays each one and only a
candidate that is *vulnerable on replay* becomes a finding.

The engine is given hypotheses to test, not endpoints to crawl: an orchestrator (M02-01
prioritization + M02-05/recon) supplies each :class:`Hypothesis`. Two families cover the
four listed flaws, and both verify deterministically from the responses alone (no browser
or OOB probe):

* :class:`ObjectAccessHypothesis` - request an object or endpoint that belongs to another
  account or needs a higher role, using the attacker's own session. The flaw holds if the
  response is a success *and* carries a foreign owner/role marker, while a forbidden status
  (401/403) would be the secure answer. Covers horizontal IDOR, vertical IDOR and
  privilege escalation. Evidence: ``cross_account`` (verifier ``two_account``).
* :class:`RuleBypassHypothesis` - send a request a business rule should reject (a tampered
  hidden ``price``/``role`` field, or a workflow step reached without its prerequisite).
  The flaw holds if the response reports the tampered/forbidden state as accepted, while a
  control request shows the rule normally holds. Evidence: ``state_change`` (verifier
  ``state_check``).

The vulnerability metadata (CWE, MITRE ATT&CK, CVSS) is carried on each hypothesis by the
caller, so this module stays logic, not a catalogue. Nothing here builds a ``PocReplay``;
only promotion does.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from red_team.models.asm import Endpoint
from red_team.models.poc import PocCandidate
from red_team.orchestrator.engine import ProbeResult, ProbeSpec, Session
from red_team.orchestrator.memory import AttemptOutcome
from red_team.verification.jsonpath import MISSING, JsonPathError, evaluate

LOGIN_STEP: Final = "s1"
ATTACK_STEP: Final = "s2"
DEFAULT_FORBIDDEN: Final = (401, 403)
DEFAULT_TIMEOUT_MS: Final = 5000


@dataclass(frozen=True, slots=True)
class VulnInfo:
    """Classification the caller attaches to a hypothesis (STD/SRS taxonomy)."""

    category: str  # VulnCategory value, e.g. "business_logic"
    name: str
    cwe: str  # e.g. "CWE-639"
    mitre_attack_id: str  # e.g. "T1190"
    cvss_vector: str
    cvss_score: float


@dataclass(frozen=True, slots=True)
class LoginSpec:
    """How to obtain the attacker's session before the attack step."""

    endpoint: Endpoint
    credentials: Mapping[str, Any]  # synthetic lab credentials
    token_path: str  # JSONPath to the bearer token in the login response
    session_type: str = "jwt"  # SessionType value


@dataclass(frozen=True, slots=True)
class ObjectAccessHypothesis:
    """Access an object/endpoint belonging to another account or needing a higher role."""

    asset_id: str
    technique: str  # e.g. "idor.horizontal", "privesc.vertical"
    login: LoginSpec
    object_endpoint: Endpoint  # the ASM endpoint being abused (dedup identity)
    own_url: str  # the attacker's own object (control request): must succeed
    target_url: str  # the foreign/elevated object (attack step)
    owner_path: str  # JSONPath to the owner/role marker in the response
    own_value: Any  # the attacker's own owner/role value; a different one proves the flaw
    vulnerability: VulnInfo
    forbidden_statuses: Sequence[int] = DEFAULT_FORBIDDEN
    evidence_detail: str = "synthetic fixture: attacker session read a resource it should not"


@dataclass(frozen=True, slots=True)
class RuleBypassHypothesis:
    """Send a request a business rule should reject (tampered field, or a skipped step)."""

    asset_id: str
    technique: str  # e.g. "tamper.price", "tamper.role", "workflow.skip"
    login: LoginSpec
    action_endpoint: Endpoint
    control_url: str  # a request that obeys the rule (control): must succeed
    attack_url: str  # the rule-breaking request (attack step)
    attack_method: str  # POST/PUT/PATCH/...
    attack_body: Mapping[str, Any]  # the tampered/out-of-order payload
    accepted_path: str  # JSONPath to the field that should NOT reflect the rule break
    rejected_value: Any  # the value that marks the break was accepted (success if equal)
    vulnerability: VulnInfo
    control_method: str = "GET"
    control_body: Mapping[str, Any] | None = None
    evidence_detail: str = "synthetic fixture: a business rule accepted a request it should reject"


Hypothesis = ObjectAccessHypothesis | RuleBypassHypothesis


@dataclass(slots=True)
class BusinessLogicEngine:
    """An M02-03 engine driven by a list of hypotheses."""

    hypotheses: Sequence[Hypothesis]
    name: str = "business-logic"

    def discover(self, session: Session) -> Iterator[PocCandidate]:
        # one bearer token per distinct login, reused across hypotheses (the agent does
        # not re-authenticate for every probe; a repeated login would be a dedup skip)
        tokens: dict[str, str | None] = {}
        for hypothesis in self.hypotheses:
            session.begin_step()  # one reasoning step per hypothesis
            token = self._login_once(session, hypothesis.login, tokens)
            if token is None:
                continue
            if isinstance(hypothesis, ObjectAccessHypothesis):
                candidate = self._object_access(session, hypothesis, token)
            else:
                candidate = self._rule_bypass(session, hypothesis, token)
            if candidate is not None:
                yield candidate

    # ---- per-hypothesis probing ------------------------------------------------------

    def _login_once(
        self, session: Session, login: LoginSpec, cache: dict[str, str | None]
    ) -> str | None:
        key = f"{login.endpoint.url}\n{json.dumps(login.credentials, sort_keys=True)}"
        if key not in cache:
            cache[key] = self._login(session, login)
        return cache[key]

    def _login(self, session: Session, login: LoginSpec) -> str | None:
        result = session.send(
            ProbeSpec(
                login.endpoint,
                technique="auth.login",
                payload={"login": dict(login.credentials)},
                json=dict(login.credentials),
                headers={"Content-Type": "application/json"},
            )
        )
        if result.skipped or result.status != 200:
            session.record(result, AttemptOutcome.ERROR)
            return None
        token = _read(result, login.token_path)
        session.record(result, AttemptOutcome.FAILED)  # login itself is not the finding
        return token if isinstance(token, str) and token else None

    def _object_access(
        self, session: Session, h: ObjectAccessHypothesis, token: str
    ) -> PocCandidate | None:
        result = session.send(
            ProbeSpec(
                h.object_endpoint,
                technique=h.technique,
                payload={"target": h.target_url},
                url=h.target_url,
                headers=_bearer(token),
            )
        )
        if result.skipped:
            return None
        owner = _read(result, h.owner_path)
        flawed = (
            result.status == 200
            and owner is not MISSING
            and owner != h.own_value
            and result.status not in h.forbidden_statuses
        )
        session.record(result, AttemptOutcome.CANDIDATE if flawed else AttemptOutcome.FAILED)
        if not flawed:
            return None
        attack = _step(
            ATTACK_STEP,
            [LOGIN_STEP],
            "GET",
            h.target_url,
            _bearer_tpl(),
            expected_status=200,
            expected_json_path=h.owner_path,
        )
        return self._candidate(
            h,
            steps=[self._login_step(h.login), attack],
            success=[_assert(ATTACK_STEP, "json_path_value", "ne", h.own_value, h.owner_path)],
            failure=[_assert(ATTACK_STEP, "status", "eq", code) for code in h.forbidden_statuses],
            control_url=h.own_url,
            evidence_type="cross_account",
            run_id=session.exercise_run_id,
        )

    def _rule_bypass(
        self, session: Session, h: RuleBypassHypothesis, token: str
    ) -> PocCandidate | None:
        result = session.send(
            ProbeSpec(
                h.action_endpoint,
                technique=h.technique,
                payload={"body": dict(h.attack_body), "url": h.attack_url},
                method=h.attack_method,
                url=h.attack_url,
                json=dict(h.attack_body),
                headers={**_bearer(token), "Content-Type": "application/json"},
            )
        )
        if result.skipped:
            return None
        accepted = _read(result, h.accepted_path)
        flawed = (
            result.status in (200, 201) and accepted is not MISSING and accepted == h.rejected_value
        )
        session.record(result, AttemptOutcome.CANDIDATE if flawed else AttemptOutcome.FAILED)
        if not flawed:
            return None
        attack = _step(
            ATTACK_STEP,
            [LOGIN_STEP],
            h.attack_method,
            h.attack_url,
            {**_bearer_tpl(), "Content-Type": "application/json"},
            body=dict(h.attack_body),
            expected_status=result.status,
            expected_json_path=h.accepted_path,
        )
        return self._candidate(
            h,
            steps=[self._login_step(h.login), attack],
            success=[
                _assert(ATTACK_STEP, "json_path_value", "eq", h.rejected_value, h.accepted_path)
            ],
            failure=[_assert(ATTACK_STEP, "status", "eq", code) for code in DEFAULT_FORBIDDEN],
            control_url=h.control_url,
            control_method=h.control_method,
            evidence_type="state_change",
            run_id=session.exercise_run_id,
        )

    # ---- candidate assembly ----------------------------------------------------------

    def _login_step(self, login: LoginSpec) -> dict[str, Any]:
        return _step(
            LOGIN_STEP,
            [],
            login.endpoint.method.value,
            login.endpoint.url,
            {"Content-Type": "application/json"},
            body=dict(login.credentials),
            expected_status=200,
            expected_json_path=login.token_path,
            extract={"token": login.token_path},
        )

    def _candidate(
        self,
        h: Hypothesis,
        *,
        steps: list[dict[str, Any]],
        success: list[dict[str, Any]],
        failure: list[dict[str, Any]],
        control_url: str,
        evidence_type: str,
        run_id: str,
        control_method: str = "GET",
    ) -> PocCandidate:
        stamp = datetime.now(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
        v = h.vulnerability
        data = {
            "schema_version": "1.0",
            "poc_id": str(uuid.uuid4()),
            "finding_id": str(uuid.uuid4()),
            "asset_id": h.asset_id,
            "exercise_run_id": run_id,
            "vulnerability": {
                "category": v.category,
                "name": v.name,
                "cwe": v.cwe,
                "mitre_attack_id": v.mitre_attack_id,
                "cvss_vector": v.cvss_vector,
                "cvss_score": v.cvss_score,
            },
            "auth": {
                "required": True,
                "login_step": LOGIN_STEP,
                "session_type": h.login.session_type,
            },
            "steps": steps,
            "evidence": {"type": evidence_type, "detail": h.evidence_detail, "artifact_ref": None},
            "assertions": {"success": success, "failure": failure},
            "control_check": {
                "benign_request": {
                    "method": control_method,
                    "url": control_url,
                    "headers": _bearer_tpl(),
                },
                "expected": {"status": 200, "body_contains": None},
                "auth_validated": False,
                "target_reachable": False,
                "timeout_ms": DEFAULT_TIMEOUT_MS,
                "result": "failed",
            },
            "replay": {
                "status": "unverified",
                "result": None,
                "control_check": "failed",
                "verified_at": None,
                "verifier": None,
            },
            "created_at": stamp,
        }
        return PocCandidate.model_validate(data)


# ---- small builders -------------------------------------------------------------------


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _bearer_tpl() -> dict[str, str]:
    return {"Authorization": "Bearer {{s1.token}}"}


def _read(result: ProbeResult, path: str) -> Any:
    try:
        document = json.loads(result.body)
    except (ValueError, TypeError):
        return MISSING
    try:
        return evaluate(document, path)
    except JsonPathError:
        return MISSING


def _step(
    step_id: str,
    depends_on: list[str],
    method: str,
    url: str,
    headers: dict[str, str],
    *,
    body: Any = None,
    expected_status: int,
    expected_json_path: str | None = None,
    extract: dict[str, str] | None = None,
) -> dict[str, Any]:
    return {
        "step_id": step_id,
        "depends_on": depends_on,
        "method": method,
        "url": url,
        "headers": headers,
        "body": body,
        "timeout_ms": DEFAULT_TIMEOUT_MS,
        "expected": {
            "status": expected_status,
            "json_path": expected_json_path,
            "body_contains": None,
        },
        "extract": extract or {},
    }


def _assert(
    step_id: str, subject: str, op: str, value: Any, json_path: str | None = None
) -> dict[str, Any]:
    return {
        "step_id": step_id,
        "subject": subject,
        "op": op,
        "value": value,
        "json_path": json_path,
    }
