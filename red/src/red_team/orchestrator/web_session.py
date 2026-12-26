"""M02-02 web & session exploitation engine - offline slice (SRS M02-02, P1).

The SRS asks this engine to test XSS, SQLi (error/boolean/time), SSRF, session
fixation/hijacking, CORS misconfiguration and clickjacking. This module ships the parts
whose proof an offline-testable verifier can supply:

* **reflected XSS** - inject a marker, let the M03-02 inspector classify the sink context
  and the surviving characters, and when a break-out is feasible, build a ``dom_execution``
  :class:`~red_team.models.poc.PocCandidate`. Execution is proved by the headless browser
  (M04-02/Playwright); the harness gate verifies the candidate once that probe observes it;
* **blind SSRF** - feed a correlation URL under the configured OOB host to a server-side
  fetch and build an ``oob_callback`` candidate. The callback, not the response, is the
  proof: the :class:`~red_team.verification.oob_probe.OobCallbackProbe` (M04-02) ties a
  listener hit back to the step by the token the URL carries;
* **time-based blind SQLi** - inject a delay payload and build a ``timing_diff`` candidate.
  The response body is unchanged, so the
  :class:`~red_team.verification.timing_probe.ResponseDiffProbe` (M04-02) proves it from a
  statistical timing difference against a benign baseline;
* **error-based SQLi, CORS and clickjacking** - detected on the harness via
  :func:`detect_error_based_sqli`, :func:`analyze_cors` and :func:`analyze_clickjacking`,
  and reported as :class:`WebWeakness` records (not findings);
* **boolean-based blind SQLi** - send an always-true and an always-false predicate against
  the benign baseline; a content split (:func:`is_boolean_blind_sqli`) with no DB error and
  no timing change confirms it, reported as a :class:`WebWeakness`;
* **session fixation / hijacking** - authenticate while presenting an attacker-planted
  session id; a login that does not rotate it (:func:`session_not_rotated`) hands over the
  authenticated session, reported as a :class:`WebWeakness`.

Why those stay weaknesses: PoC v1.0 has no ``EvidenceType`` for a SQL-error leak, a header
misconfiguration, a boolean content-diff or a session-handling flaw (its non-probe kinds are
cross-account, state-change and prompt-leak), and its ``AssertionSubject`` set has no
``header`` subject, so a CORS, clickjacking, boolean-diff or fixation fact cannot be written
as a PoC assertion at all. Rather than mislabel them, the engine surfaces them for triage
and leaves the representation to a shared-contract decision (ADR-005).

The three probe-backed candidates assert ``evidence_observed`` on the attack step, so the
proof source is always an :class:`~red_team.verification.probes.EvidenceProbe`, never the
engine's own read of the response. A run that mixes them verifies each through the probe
its evidence type names: the harness (:func:`~red_team.orchestrator.engine.run_engine`)
selects that probe per candidate from its ``probes`` mapping.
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
#: boolean_diff's second attack step (the false-predicate request, alongside ATTACK_STEP's
#: true-predicate one -- both assert evidence_observed against the same baseline).
FALSE_PREDICATE_STEP: Final = "s3"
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


@dataclass(frozen=True, slots=True)
class SsrfHypothesis:
    """Blind SSRF: a parameter whose value a server-side fetch dereferences.

    The out-of-band URL carries a per-exercise correlation token under the configured OOB
    host and rides in the query, so the replayed step's URL carries that token and the
    :class:`~red_team.verification.oob_probe.OobCallbackProbe` can tie a listener hit back
    to this step. The proof is the callback, not the response, so the harness gate verifies
    the candidate only once that probe observes it.
    """

    asset_id: str
    login: LoginSpec
    endpoint: Endpoint
    base_url: str  # the request URL without the injected parameter
    param: str  # the parameter that reaches a server-side fetch
    oob_url: str  # the OOB listener URL, token under the configured OOB host
    control_url: str  # a benign authed URL that returns 200 (the control request)
    vulnerability: VulnInfo
    technique: str = "ssrf.oob"
    forbidden_status: int = 403
    evidence_detail: str = "synthetic fixture: the server fetched the out-of-band URL"


@dataclass(frozen=True, slots=True)
class BlindSqliTimingHypothesis:
    """Time-based blind SQLi: an injected delay payload that makes the response an outlier.

    The response body is identical whether or not the injection fires, so the proof is the
    statistical timing difference the
    :class:`~red_team.verification.timing_probe.ResponseDiffProbe` measures against a benign
    baseline, not anything the engine can read from the body.
    """

    asset_id: str
    login: LoginSpec
    endpoint: Endpoint
    base_url: str  # the request URL without the injected parameter
    param: str  # the injectable parameter
    delay_payload: str  # a value that makes a vulnerable backend sleep
    control_url: str  # a benign authed URL that returns 200 (the control request)
    vulnerability: VulnInfo
    technique: str = "sqli.time_based"
    forbidden_status: int = 403
    evidence_detail: str = (
        "synthetic fixture: the injected delay made the response a timing outlier"
    )


@dataclass(frozen=True, slots=True)
class BooleanSqliHypothesis:
    """Boolean-based blind SQLi: a TRUE and a FALSE predicate give different responses.

    No DB error and no timing change -- the tell is a content difference between a predicate
    that is always true (behaves like the benign baseline) and one that is always false
    (differs). Exported with ADR-005's ``boolean_diff`` evidence type: the true-predicate step
    asserts ``evidence_observed`` false (matches the baseline) and the false-predicate step
    asserts it true (diverges), both against the same
    :class:`~red_team.verification.timing_probe.ContentSampler` baseline.
    """

    asset_id: str
    endpoint: Endpoint
    base_url: str
    param: str
    true_value: str  # a predicate that is always true, e.g. 1' AND '1'='1
    false_value: str  # a predicate that is always false, e.g. 1' AND '1'='2
    control_url: str  # a benign authed URL that returns 200 (the control request)
    vulnerability: VulnInfo
    benign_value: str = "1"  # the un-injected baseline value
    login: LoginSpec | None = None
    technique: str = "sqli.boolean_blind"
    forbidden_status: int = 403
    evidence_detail: str = (
        "the always-true predicate matched the benign baseline while the always-false "
        "predicate's response diverged from it"
    )


@dataclass(frozen=True, slots=True)
class SessionFixationHypothesis:
    """Session fixation / hijacking: the session id is not rotated when the user authenticates.

    An attacker who plants a session id before login keeps a valid handle to the victim's
    authenticated session afterwards. The tell: the login does not set a new session cookie,
    so the planted value survives. Exported with ADR-005's ``session_fixation`` evidence
    type and ``session_check`` verifier (:class:`~red_team.verification.session_probe.
    SessionCheckProbe`): the login step's own ``Set-Cookie`` is the proof, so no separate
    control request is needed, but the schema still requires one (reused as the planted
    cookie's own name=value, which ``_FIXATION_PLANT`` cross-field rule confines to this
    evidence type only).
    """

    asset_id: str
    login: LoginSpec
    control_url: str  # a benign authed URL that returns 200 (the control request)
    vulnerability: VulnInfo
    cookie_name: str = "connect.sid"  # the lab's session cookie
    planted_value: str = "fixation-plant-lab00001"  # must match FIXATION_COOKIE_RE
    technique: str = "session.fixation"
    forbidden_status: int = 403
    evidence_detail: str = (
        "session id not rotated on login: a planted session survived authentication"
    )


Hypothesis = (
    ReflectedXssHypothesis
    | SqliErrorHypothesis
    | HeaderExposureHypothesis
    | SsrfHypothesis
    | BlindSqliTimingHypothesis
    | BooleanSqliHypothesis
    | SessionFixationHypothesis
)


@dataclass(slots=True)
class WebSessionEngine:
    """An M02-02 engine. Yields probe-verified candidates; records the rest as weaknesses."""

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
            elif isinstance(hypothesis, SsrfHypothesis):
                candidate = self._ssrf(session, hypothesis, tokens)
                if candidate is not None:
                    yield candidate
            elif isinstance(hypothesis, BlindSqliTimingHypothesis):
                candidate = self._blind_sqli_timing(session, hypothesis, tokens)
                if candidate is not None:
                    yield candidate
            elif isinstance(hypothesis, SqliErrorHypothesis):
                self._error_sqli(session, hypothesis, tokens)
            elif isinstance(hypothesis, BooleanSqliHypothesis):
                candidate = self._boolean_sqli(session, hypothesis, tokens)
                if candidate is not None:
                    yield candidate
            elif isinstance(hypothesis, SessionFixationHypothesis):
                candidate = self._session_fixation(session, hypothesis, tokens)
                if candidate is not None:
                    yield candidate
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

    # ---- blind SSRF (OOB callback) ---------------------------------------------------

    def _ssrf(
        self, session: Session, h: SsrfHypothesis, tokens: dict[str, str | None]
    ) -> PocCandidate | None:
        token = self._token(session, h.login, tokens)
        if token is None:
            return None
        # the OOB URL rides in the query unencoded, so the token stays a clean label in the
        # replayed step's URL for the OobCallbackProbe to read (percent-encoding %2f would
        # fuse onto it); the wire request still encodes it, and its host is in scope
        attack_url = f"{h.base_url}?{h.param}={h.oob_url}"
        result = session.send(
            ProbeSpec(
                h.endpoint,
                technique=h.technique,
                payload={"ssrf": h.base_url, "param": h.param},
                url=attack_url,
                headers=_bearer(token),
            )
        )
        if result.skipped or result.status is None:
            return None
        # a blind callback leaves no trace in this response; the OOB probe is the arbiter
        session.record(result, AttemptOutcome.CANDIDATE)
        return self._probe_candidate(session, h, attack_url, "oob_callback")

    # ---- time-based blind SQLi -------------------------------------------------------

    def _blind_sqli_timing(
        self, session: Session, h: BlindSqliTimingHypothesis, tokens: dict[str, str | None]
    ) -> PocCandidate | None:
        token = self._token(session, h.login, tokens)
        if token is None:
            return None
        attack_url = f"{h.base_url}?{h.param}={quote(h.delay_payload, safe='')}"
        result = session.send(
            ProbeSpec(
                h.endpoint,
                technique=h.technique,
                payload={"sqli_time": h.delay_payload, "param": h.param},
                url=attack_url,
                headers=_bearer(token),
            )
        )
        if result.skipped or result.status is None:
            return None
        # the bodies match; only the timing probe can tell the delayed response apart
        session.record(result, AttemptOutcome.CANDIDATE)
        return self._probe_candidate(session, h, attack_url, "timing_diff")

    def _probe_candidate(
        self,
        session: Session,
        h: SsrfHypothesis | BlindSqliTimingHypothesis,
        attack_url: str,
        evidence_type: str,
    ) -> PocCandidate:
        """A login + single GET whose proof is ``evidence_observed`` on the attack step."""
        steps = [
            _login_step(h.login),
            _step(
                ATTACK_STEP,
                [LOGIN_STEP],
                "GET",
                attack_url,
                _bearer_tpl(),
                expected_status=200,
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
            evidence_type=evidence_type,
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

    # ---- boolean-based blind SQLi (content-diff evidence, ADR-005 s5) ----------------

    def _boolean_sqli(
        self, session: Session, h: BooleanSqliHypothesis, tokens: dict[str, str | None]
    ) -> PocCandidate | None:
        token = self._token(session, h.login, tokens)
        headers = _bearer(token) if token else {}

        def probe(value: str) -> ProbeResult:
            return session.send(
                ProbeSpec(
                    h.endpoint,
                    technique=h.technique,
                    payload={"sqli_bool": value},
                    url=f"{h.base_url}?{h.param}={quote(value, safe='')}",
                    headers=headers,
                )
            )

        baseline, truth, falsehood = (
            probe(h.benign_value),
            probe(h.true_value),
            probe(h.false_value),
        )
        if baseline.skipped or truth.skipped or falsehood.skipped:
            session.record(baseline, AttemptOutcome.FAILED)
            return None
        session.record(baseline, AttemptOutcome.FAILED)
        if not is_boolean_blind_sqli(baseline.body, truth.body, falsehood.body):
            session.record(truth, AttemptOutcome.FAILED)
            session.record(falsehood, AttemptOutcome.FAILED)
            return None
        session.record(truth, AttemptOutcome.CANDIDATE)
        session.record(falsehood, AttemptOutcome.CANDIDATE)
        if h.login is None:
            # no auth to build a login step from: report the detection, nothing to export
            self.weaknesses.append(
                WebWeakness(
                    h.technique,
                    h.base_url,
                    "boolean-based blind SQLi: the always-true predicate matched the benign "
                    "baseline while the always-false one diverged (no login configured, so "
                    "a PoC cannot be built)",
                    "high",
                    truth.status,
                )
            )
            return None
        return self._boolean_sqli_candidate(session, h)

    def _boolean_sqli_candidate(
        self, session: Session, h: BooleanSqliHypothesis
    ) -> PocCandidate:
        """Login, then the true- and false-predicate requests, both assertions against the
        same :class:`~red_team.verification.timing_probe.ContentSampler` baseline."""
        true_url = f"{h.base_url}?{h.param}={quote(h.true_value, safe='')}"
        false_url = f"{h.base_url}?{h.param}={quote(h.false_value, safe='')}"
        steps = [
            _login_step(h.login),
            _step(ATTACK_STEP, [LOGIN_STEP], "GET", true_url, _bearer_tpl(), expected_status=200),
            _step(
                FALSE_PREDICATE_STEP,
                [LOGIN_STEP],
                "GET",
                false_url,
                _bearer_tpl(),
                expected_status=200,
            ),
        ]
        data = _candidate_dict(
            asset_id=h.asset_id,
            run_id=session.exercise_run_id,
            vulnerability=h.vulnerability,
            login=h.login,
            steps=steps,
            success=[
                _assert(ATTACK_STEP, "evidence_observed", "eq", False),
                _assert(FALSE_PREDICATE_STEP, "evidence_observed", "eq", True),
            ],
            failure=[_assert(ATTACK_STEP, "status", "eq", h.forbidden_status)],
            evidence_type="boolean_diff",
            evidence_detail=h.evidence_detail,
            control_url=h.control_url,
        )
        return PocCandidate.model_validate(data)

    # ---- session fixation / hijacking (session-check evidence, ADR-005 s6) ----------

    def _session_fixation(
        self, session: Session, h: SessionFixationHypothesis, tokens: dict[str, str | None]
    ) -> PocCandidate | None:
        # authenticate while presenting an attacker-planted session id; a secure app rotates
        # it on login, a vulnerable one keeps it, handing the attacker the authed session
        result = session.send(
            ProbeSpec(
                h.login.endpoint,
                technique=h.technique,
                payload={"login": dict(h.login.credentials), "planted_session": h.planted_value},
                json=dict(h.login.credentials),
                headers={
                    "Content-Type": "application/json",
                    "Cookie": f"{h.cookie_name}={h.planted_value}",
                },
            )
        )
        if result.skipped:
            return None
        authenticated = result.status == 200
        if not authenticated or not session_not_rotated(
            h.planted_value, result.headers.get("set-cookie"), h.cookie_name
        ):
            session.record(result, AttemptOutcome.FAILED)
            return None
        session.record(result, AttemptOutcome.CANDIDATE)
        return self._session_fixation_candidate(session, h)

    def _session_fixation_candidate(
        self, session: Session, h: SessionFixationHypothesis
    ) -> PocCandidate:
        """A single login step carrying the planted cookie; the proof is
        ``evidence_observed`` on that same step, read by
        :class:`~red_team.verification.session_probe.SessionCheckProbe` off its own
        ``Set-Cookie`` (module docstring)."""
        steps = [
            _step(
                LOGIN_STEP,
                [],
                h.login.endpoint.method.value,
                h.login.endpoint.url,
                {
                    "Content-Type": "application/json",
                    "Cookie": f"{h.cookie_name}={h.planted_value}",
                },
                body=dict(h.login.credentials),
                expected_status=200,
                expected_json_path=h.login.token_path,
                extract={"token": h.login.token_path},
            )
        ]
        data = _candidate_dict(
            asset_id=h.asset_id,
            run_id=session.exercise_run_id,
            vulnerability=h.vulnerability,
            login=h.login,
            steps=steps,
            success=[_assert(LOGIN_STEP, "evidence_observed", "eq", True)],
            failure=[_assert(LOGIN_STEP, "status", "eq", h.forbidden_status)],
            evidence_type="session_fixation",
            evidence_detail=h.evidence_detail,
            control_url=h.control_url,
        )
        return PocCandidate.model_validate(data)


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


def is_boolean_blind_sqli(baseline: str, true_body: str, false_body: str) -> bool:
    """True when an always-true predicate reproduces the baseline but an always-false one does not.

    That split -- same response for the benign and the always-true value, a different one for
    the always-false value -- is the boolean-based blind SQLi signature: the predicate is being
    evaluated by the database, with no error message and no timing change to go on.
    """
    return bool(true_body) and true_body == baseline and false_body != baseline


def session_not_rotated(planted_value: str, set_cookie: str | None, cookie_name: str) -> bool:
    """True when a login did not issue a fresh session id, so a planted one survives.

    No ``Set-Cookie`` for the session, or one that echoes the planted value, means the
    authenticated session is still the attacker-chosen id (fixation). A ``Set-Cookie`` that
    assigns any other value is a rotation, which defeats fixation.
    """
    if not set_cookie:
        return True
    prefix = f"{cookie_name}="
    for morsel in set_cookie.split(","):
        field_part = morsel.strip().split(";", 1)[0].strip()
        if field_part.startswith(prefix):
            return field_part[len(prefix) :] == planted_value
    return True  # the login set cookies, but none of them a new session id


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
