"""M02-02 web & session exploitation engine - offline slice (SRS M02-02, P1).

The SRS asks this engine to test XSS, SQLi (error/boolean/time), SSRF, session
fixation/hijacking, CORS misconfiguration and clickjacking. This module is the part that
needs no out-of-band verifier, so it ships now:

* **reflected XSS** - inject a marker, let the M03-02 inspector classify the sink context
  and the surviving characters, and when a break-out is feasible, build a ``dom_execution``
  :class:`~red_team.models.poc.PocCandidate`. Execution itself is proved by the headless
  browser (M04-02/Playwright); the harness gate verifies the candidate once that probe
  observes it, which the tests stand in for with a stub probe;
* **error-based SQLi, CORS and clickjacking** - detected on the harness via
  :func:`detect_error_based_sqli`, :func:`analyze_cors` and :func:`analyze_clickjacking`,
  and reported as :class:`WebWeakness` records (not findings).

Why those three are not yet findings: PoC v1.0 has no ``EvidenceType`` for a SQL-error
leak or a header misconfiguration (its non-probe kinds are cross-account, state-change and
prompt-leak), and its ``AssertionSubject`` set has no ``header`` subject, so a CORS or
clickjacking fact cannot be written as a PoC assertion at all. Rather than mislabel them,
the engine surfaces them for triage and leaves the representation to a shared-contract
decision. Blind-SQLi timing, SSRF OOB callbacks and DOM execution itself are M04-02.

Detection logic only: it runs on the :mod:`~red_team.orchestrator.engine` harness, so the
governor, scope guard, memory and the R1 gate all apply. Nothing here builds a PocReplay.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Final
from urllib.parse import quote

from red_team.models.asm import Endpoint
from red_team.models.poc import PocCandidate
from red_team.orchestrator.business_logic import LoginSpec, VulnInfo
from red_team.orchestrator.context_inspector import (
    DEFAULT_SPECIALS,
    BreakoutPlan,
    SinkContext,
    build_probe,
    observe_filtering,
    recommend_breakout,
    surviving_chars,
)
from red_team.orchestrator.engine import ProbeResult, ProbeSpec, Session
from red_team.orchestrator.memory import AttemptOutcome

LOGIN_STEP: Final = "s1"
ATTACK_STEP: Final = "s2"
DEFAULT_TIMEOUT_MS: Final = 5000
#: contexts where a reflected marker can reach script execution given the right break-out
_EXECUTABLE_CONTEXTS: Final = frozenset(
    {
        SinkContext.HTML_TEXT,
        SinkContext.ATTR_DOUBLE,
        SinkContext.ATTR_SINGLE,
        SinkContext.ATTR_UNQUOTED,
        SinkContext.SCRIPT_TEXT,
        SinkContext.SCRIPT_STRING_DOUBLE,
        SinkContext.SCRIPT_STRING_SINGLE,
        SinkContext.SCRIPT_TEMPLATE,
    }
)


@dataclass(frozen=True, slots=True)
class WebWeakness:
    """A detected weakness that is not yet a PoC (module docstring on why)."""

    technique: str
    endpoint_url: str
    detail: str
    severity: str  # "high" | "medium" | "low"
    status: int | None = None


@dataclass(frozen=True, slots=True)
class ReflectedXssHypothesis:
    asset_id: str
    login: LoginSpec
    endpoint: Endpoint  # the reflecting endpoint (dedup identity)
    base_url: str  # the request URL without the injected parameter
    param: str  # the query parameter the marker rides in
    marker: str  # a unique alphanumeric canary
    control_url: str  # a benign authed URL that returns 200 (the control request)
    vulnerability: VulnInfo
    technique: str = "xss.reflected"
    forbidden_status: int = 403
    evidence_detail: str = "synthetic fixture: marker reflected into an executable sink context"


@dataclass(frozen=True, slots=True)
class SqliErrorHypothesis:
    """Error-based SQLi: a syntax-breaking probe that makes the backend leak a DB error."""

    endpoint: Endpoint
    base_url: str
    param: str
    breaking_value: str  # a value expected to break SQL syntax, e.g. a lone quote
    login: LoginSpec | None = None
    technique: str = "sqli.error_based"


@dataclass(frozen=True, slots=True)
class HeaderExposureHypothesis:
    """Header-level checks: CORS reflection and clickjacking framability."""

    endpoint: Endpoint
    url: str
    probe_origin: str = "https://attacker.example"
    login: LoginSpec | None = None
    technique: str = "header.exposure"


Hypothesis = ReflectedXssHypothesis | SqliErrorHypothesis | HeaderExposureHypothesis


@dataclass(slots=True)
class WebSessionEngine:
    """An M02-02 engine. Yields verifiable XSS candidates; records the rest as weaknesses."""

    hypotheses: Sequence[Hypothesis]
    name: str = "web-session"
    weaknesses: list[WebWeakness] = field(default_factory=list)

    def discover(self, session: Session) -> Iterator[PocCandidate]:
        tokens: dict[str, str | None] = {}
        for hypothesis in self.hypotheses:
            session.begin_step()
            if isinstance(hypothesis, ReflectedXssHypothesis):
                candidate = self._reflected_xss(session, hypothesis, tokens)
                if candidate is not None:
                    yield candidate
            elif isinstance(hypothesis, SqliErrorHypothesis):
                self._error_sqli(session, hypothesis, tokens)
            else:
                self._header_exposure(session, hypothesis, tokens)

    # ---- login (shared) --------------------------------------------------------------

    def _token(
        self, session: Session, login: LoginSpec | None, cache: dict[str, str | None]
    ) -> str | None:
        if login is None:
            return None
        key = login.endpoint.url
        if key not in cache:
            result = session.send(
                ProbeSpec(
                    login.endpoint,
                    technique="auth.login",
                    payload={"login": dict(login.credentials)},
                    json=dict(login.credentials),
                    headers={"Content-Type": "application/json"},
                )
            )
            token = None
            if not result.skipped and result.status == 200:
                from red_team.orchestrator.business_logic import _read

                found = _read(result, login.token_path)
                token = found if isinstance(found, str) and found else None
            session.record(result, AttemptOutcome.FAILED)
            cache[key] = token
        return cache[key]

    # ---- reflected XSS ---------------------------------------------------------------

    def _reflected_xss(
        self, session: Session, h: ReflectedXssHypothesis, tokens: dict[str, str | None]
    ) -> PocCandidate | None:
        token = self._token(session, h.login, tokens)
        if token is None:
            return None
        probe_url = f"{h.base_url}?{h.param}={quote(build_probe(h.marker, DEFAULT_SPECIALS))}"
        result = session.send(
            ProbeSpec(
                h.endpoint,
                technique=h.technique,
                payload={"xss": h.base_url, "param": h.param},
                url=probe_url,
                headers=_bearer(token),
                marker=h.marker,
            )
        )
        if result.skipped:
            return None
        plan = self._breakout(result)
        flawed = plan is not None
        session.record(result, AttemptOutcome.CANDIDATE if flawed else AttemptOutcome.FAILED)
        if not flawed:
            return None
        attack_url = f"{h.base_url}?{h.param}={quote(_xss_payload(plan, h.marker))}"
        return self._xss_candidate(session, h, attack_url)

    def _breakout(self, result: ProbeResult) -> BreakoutPlan | None:
        """The first feasible break-out for a reflection in an executable context, else None."""
        if result.status != 200 or not result.reflections:
            return None
        outcomes = observe_filtering(result.body, _marker_of(result), DEFAULT_SPECIALS)
        survived = surviving_chars(outcomes)
        for reflection in result.reflections:
            if reflection.context not in _EXECUTABLE_CONTEXTS:
                continue
            for plan in recommend_breakout(reflection, survived):
                if plan.feasible:
                    return plan
        return None

    def _xss_candidate(
        self, session: Session, h: ReflectedXssHypothesis, attack_url: str
    ) -> PocCandidate:
        steps = [
            _login_step(h.login),
            _step(
                ATTACK_STEP,
                [LOGIN_STEP],
                "GET",
                attack_url,
                _bearer_tpl(),
                expected_status=200,
                expected_body_contains=h.marker,
            ),
        ]
        data = _candidate_dict(
            asset_id=h.asset_id,
            run_id=session.exercise_run_id,
            vulnerability=h.vulnerability,
            login=h.login,
            steps=steps,
            success=[_assert(ATTACK_STEP, "evidence_observed", "eq", True)],
            failure=[_assert(ATTACK_STEP, "status", "eq", h.forbidden_status)],
            evidence_type="dom_execution",
            evidence_detail=h.evidence_detail,
            control_url=h.control_url,
        )
        return PocCandidate.model_validate(data)

    # ---- error-based SQLi ------------------------------------------------------------

    def _error_sqli(
        self, session: Session, h: SqliErrorHypothesis, tokens: dict[str, str | None]
    ) -> None:
        token = self._token(session, h.login, tokens)
        headers = _bearer(token) if token else {}
        probe_url = f"{h.base_url}?{h.param}={quote(h.breaking_value)}"
        result = session.send(
            ProbeSpec(
                h.endpoint,
                technique=h.technique,
                payload={"sqli": h.breaking_value},
                url=probe_url,
                headers=headers,
            )
        )
        if result.skipped:
            return
        signals = detect_error_based_sqli(result.body)
        if signals:
            session.record(result, AttemptOutcome.CANDIDATE)
            dbms = ", ".join(signals)
            self.weaknesses.append(
                WebWeakness(
                    h.technique,
                    h.base_url,
                    f"database error leaked ({dbms})",
                    "high",
                    result.status,
                )
            )
        else:
            session.record(result, AttemptOutcome.FAILED)

    # ---- CORS / clickjacking ---------------------------------------------------------

    def _header_exposure(
        self, session: Session, h: HeaderExposureHypothesis, tokens: dict[str, str | None]
    ) -> None:
        token = self._token(session, h.login, tokens)
        headers = {"Origin": h.probe_origin}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        result = session.send(
            ProbeSpec(
                h.endpoint,
                technique=h.technique,
                payload={"headers": h.url},
                url=h.url,
                headers=headers,
            )
        )
        if result.skipped:
            return
        found = [
            w
            for w in (
                analyze_cors(h.probe_origin, result.headers, h.url, result.status),
                analyze_clickjacking(result.headers, h.url, result.status),
            )
            if w is not None
        ]
        self.weaknesses.extend(found)
        session.record(result, AttemptOutcome.CANDIDATE if found else AttemptOutcome.FAILED)


# ---- detection analyzers (pure) -------------------------------------------------------


def detect_error_based_sqli(body: str) -> tuple[str, ...]:
    """The DBMS names whose error signatures appear in ``body`` (reusing M03-02)."""
    from red_team.orchestrator.context_inspector import detect_sql_errors

    return tuple(dict.fromkeys(s.dbms for s in detect_sql_errors(body)))


def analyze_cors(
    origin: str, headers: Mapping[str, str], url: str, status: int | None
) -> WebWeakness | None:
    """Flag a CORS policy that trusts an attacker origin with credentials."""
    acao = headers.get("access-control-allow-origin")
    credentials = headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    if acao == origin and credentials:
        return WebWeakness(
            "cors.reflected_origin",
            url,
            f"Access-Control-Allow-Origin reflects {origin} with credentials",
            "high",
            status,
        )
    if acao == "*" and credentials:
        return WebWeakness(
            "cors.wildcard_credentials",
            url,
            "Access-Control-Allow-Origin '*' sent with credentials",
            "high",
            status,
        )
    return None


def analyze_clickjacking(
    headers: Mapping[str, str], url: str, status: int | None
) -> WebWeakness | None:
    """Flag a response with no framing protection (no X-Frame-Options, no CSP ancestors)."""
    xfo = headers.get("x-frame-options")
    csp = headers.get("content-security-policy", "").lower()
    if xfo is None and "frame-ancestors" not in csp:
        return WebWeakness(
            "clickjacking.framable",
            url,
            "no X-Frame-Options and no CSP frame-ancestors",
            "medium",
            status,
        )
    return None


# ---- builders -------------------------------------------------------------------------


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _bearer_tpl() -> dict[str, str]:
    return {"Authorization": "Bearer {{s1.token}}"}


def _marker_of(result: ProbeResult) -> str:
    return result.spec.marker or ""


def _xss_payload(plan: BreakoutPlan, marker: str) -> str:
    """A minimal, context-appropriate break-out carrying the marker. Not weaponised."""
    return f"{plan.strategy}:{marker}"


def _login_step(login: LoginSpec) -> dict[str, Any]:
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
    expected_body_contains: str | None = None,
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
            "body_contains": expected_body_contains,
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


def _candidate_dict(
    *,
    asset_id: str,
    run_id: str,
    vulnerability: VulnInfo,
    login: LoginSpec,
    steps: list[dict[str, Any]],
    success: list[dict[str, Any]],
    failure: list[dict[str, Any]],
    evidence_type: str,
    evidence_detail: str,
    control_url: str,
) -> dict[str, Any]:
    stamp = datetime.now(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    v = vulnerability
    return {
        "schema_version": "1.0",
        "poc_id": str(uuid.uuid4()),
        "finding_id": str(uuid.uuid4()),
        "asset_id": asset_id,
        "exercise_run_id": run_id,
        "vulnerability": {
            "category": v.category,
            "name": v.name,
            "cwe": v.cwe,
            "mitre_attack_id": v.mitre_attack_id,
            "cvss_vector": v.cvss_vector,
            "cvss_score": v.cvss_score,
        },
        "auth": {"required": True, "login_step": LOGIN_STEP, "session_type": login.session_type},
        "steps": steps,
        "evidence": {"type": evidence_type, "detail": evidence_detail, "artifact_ref": None},
        "assertions": {"success": success, "failure": failure},
        "control_check": {
            "benign_request": {"method": "GET", "url": control_url, "headers": _bearer_tpl()},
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
