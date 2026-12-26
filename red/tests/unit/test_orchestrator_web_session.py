"""M02-02 web/session engine - offline slice. Reflected XSS through the gate (stub probe
for the M04-02 browser), plus error-based-SQLi / CORS / clickjacking detection. Also the
probe-backed candidates: blind SSRF verified by the real OobCallbackProbe (the token in the
step URL ties a listener hit back to the step), and time-based blind SQLi, whose real
timing math lives in test_timing_probe -- offline replay cannot produce a genuine outlier
(the FakeClock advances uniformly), so a response_diff stub stands in for the probe here,
as the browser stub does for XSS. A mixed run routes each candidate to the right probe via
run_engine's ``probes`` mapping. Offline."""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from red_team.models.asm import AttackSurfaceMap, Endpoint
from red_team.models.poc import EvidenceType, PocCandidate, PocReplay, ReplayResult, Verifier
from red_team.orchestrator.business_logic import LoginSpec, VulnInfo
from red_team.orchestrator.engine import Session, run_engine
from red_team.orchestrator.governor import GovernorLimits, LoopGovernor
from red_team.orchestrator.memory import AttemptOutcome, MemoryStore
from red_team.orchestrator.web_session import (
    BlindSqliTimingHypothesis,
    BooleanSqliHypothesis,
    HeaderExposureHypothesis,
    ReflectedXssHypothesis,
    SessionFixationHypothesis,
    SqliErrorHypothesis,
    SsrfHypothesis,
    WebSessionEngine,
    WebWeakness,
    analyze_clickjacking,
    analyze_cors,
    detect_error_based_sqli,
    is_boolean_blind_sqli,
    session_not_rotated,
)
from red_team.reporting.secrets import SecretStore
from red_team.verification.oob_probe import InMemoryOobListener, OobCallbackProbe
from red_team.verification.probes import Observation, ResponseView
from red_team.verification.session_probe import SessionCheckProbe
from red_team.verification.timing_probe import ResponseDiffProbe
from tests.conftest import FIXTURE_DIR, FIXTURE_EXERCISE_RUN_ID, load_json
from tests.unit.test_replay_engine import StubProbe

HOST = "http://juice-shop.lab:3000"
TOKEN = "eyJhbGciOiJub25lIn0." + "c3ludGhldGljLWxhYi10b2tlbg" * 2  # synthetic, never real
CREDS = {"email": "synthetic.alice@juice-shop.lab", "password": "lab-only-pass-1"}
MARK = "CANARY7x"

XSS_VULN = VulnInfo(
    category="web",
    name="Reflected XSS",
    cwe="CWE-79",
    mitre_attack_id="T1059.007",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    cvss_score=6.1,
)

BOOLEAN_SQLI_VULN = VulnInfo(
    category="web",
    name="Boolean-based blind SQL injection",
    cwe="CWE-89",
    mitre_attack_id="T1190",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    cvss_score=6.5,
)

SESSION_FIXATION_VULN = VulnInfo(
    category="web",
    name="Session fixation",
    cwe="CWE-384",
    mitre_attack_id="T1550",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    cvss_score=8.1,
)


class WebLab:
    """A synthetic web target: a reflecting search, a SQL-error page, and header variants."""

    def __init__(
        self,
        *,
        xss_sink: str = "attr_double",  # attr_double | encoded | comment | none
        sql_error: bool = True,
        cors: str = "reflect",  # reflect | wildcard | safe
        frame_guard: bool = False,
        login_ok: bool = True,
        boolean_blind: bool = True,  # True: /items evaluates the injected predicate
        session_rotates: bool = False,  # True: login issues a fresh session id (fixation-safe)
    ) -> None:
        self.xss_sink = xss_sink
        self.sql_error = sql_error
        self.cors = cors
        self.frame_guard = frame_guard
        self.login_ok = login_ok
        self.boolean_blind = boolean_blind
        self.session_rotates = session_rotates
        self.requests: list[httpx.Request] = []
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        query = parse_qs(urlparse(str(request.url)).query)
        q = query.get("q", [""])[0]
        if path == "/rest/user/login" and request.method == "POST":
            if not self.login_ok:
                return httpx.Response(503, text="maintenance")
            headers = {}
            if self.session_rotates:  # a secure app rotates the session id on authentication
                headers["Set-Cookie"] = "connect.sid=rotated-7f3a9c; HttpOnly; Path=/"
            return httpx.Response(
                200, json={"authentication": {"token": TOKEN, "bid": 1}}, headers=headers
            )
        if path == "/items":  # boolean-blind SQLi sink
            return self._items(query.get("id", [""])[0])
        if path == "/rest/products":  # the XSS control request
            return httpx.Response(200, text="products: apple, banana")
        if path == "/search":
            return self._search(q)
        if path == "/profile":
            return self._profile()
        if path == "/fetch":  # SSRF sink: accepts the URL, body says nothing about the fetch
            return httpx.Response(200, json={"status": "queued"})
        if path == "/report":  # time-based SQLi sink: identical body whether or not it slept
            return httpx.Response(200, json={"rows": 0})
        return httpx.Response(404, text="missing")

    def _search(self, q: str) -> httpx.Response:
        if self.xss_sink == "none":
            return httpx.Response(200, text="<p>no results</p>")
        if self.sql_error and "'" in q and MARK not in q:  # the SQLi probe (no XSS marker)
            return httpx.Response(
                200, text="You have an error in your SQL syntax; check the manual near ''"
            )
        if self.xss_sink == "encoded":  # a filter HTML-encodes the dangerous characters
            safe = q.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            return httpx.Response(200, text=f'<input value="{safe}">')
        if self.xss_sink == "comment":  # reflected only into a non-executable comment
            return httpx.Response(200, text=f"<!-- {q} -->")
        return httpx.Response(200, text=f'<input value="{q}">')  # reflected verbatim

    def _profile(self) -> httpx.Response:
        headers: dict[str, str] = {}
        if self.cors == "reflect":
            headers["Access-Control-Allow-Origin"] = "https://attacker.example"
            headers["Access-Control-Allow-Credentials"] = "true"
        elif self.cors == "wildcard":
            headers["Access-Control-Allow-Origin"] = "*"
            headers["Access-Control-Allow-Credentials"] = "true"
        else:
            headers["Access-Control-Allow-Origin"] = "https://trusted.example"
        if self.frame_guard:
            headers["X-Frame-Options"] = "DENY"
        return httpx.Response(200, json={"ok": True}, headers=headers)

    def _items(self, item_id: str) -> httpx.Response:
        found = httpx.Response(200, text="item: widget #1")
        missing = httpx.Response(200, text="no item found")
        if not self.boolean_blind:  # parameterised query: the whole value is a literal id
            return found if item_id == "1" else missing
        if "'1'='2" in item_id:  # the always-false predicate -> no row
            return missing
        return found  # the benign id and the always-true predicate both match the row


@pytest.fixture
def memory() -> MemoryStore:
    store = MemoryStore(FIXTURE_EXERCISE_RUN_ID, SecretStore())
    store.add_surface(AttackSurfaceMap.model_validate(load_json(FIXTURE_DIR / "asm_sample.json")))
    for eid, path, method in [
        ("ep-800", "/profile", "GET"),
        ("ep-801", "/fetch", "GET"),
        ("ep-802", "/report", "GET"),
        ("ep-803", "/items", "GET"),
    ]:
        store.add_endpoint(
            Endpoint.model_validate(
                {"id": eid, "url": f"{HOST}{path}", "method": method, "source": "crawl"}
            )
        )
    return store


def session_for(memory: MemoryStore, guard, correlation, lab: WebLab, **limits) -> Session:
    governor = LoopGovernor(memory, GovernorLimits(**limits) if limits else None)
    return Session(
        guard=guard,
        correlation=correlation,
        memory=memory,
        governor=governor,
        secrets=memory._store,
        transport=lab.transport,
    )


def ep(memory: MemoryStore, endpoint_id: str) -> Endpoint:
    return memory.endpoint(endpoint_id)


def login_spec(memory: MemoryStore) -> LoginSpec:
    return LoginSpec(ep(memory, "ep-001"), CREDS, "$.authentication.token")


def xss_hypothesis(memory: MemoryStore) -> ReflectedXssHypothesis:
    return ReflectedXssHypothesis(
        asset_id="d8162aaf-6c70-42ed-8e96-7ffa40104d0e",
        login=login_spec(memory),
        endpoint=ep(memory, "ep-002"),
        base_url=f"{HOST}/search",
        param="q",
        marker=MARK,
        control_url=f"{HOST}/rest/products",
        vulnerability=XSS_VULN,
    )


def sqli_hypothesis(memory: MemoryStore) -> SqliErrorHypothesis:
    return SqliErrorHypothesis(
        endpoint=ep(memory, "ep-002"),
        base_url=f"{HOST}/search",
        param="q",
        breaking_value="'",
        login=login_spec(memory),
    )


def header_hypothesis(memory: MemoryStore) -> HeaderExposureHypothesis:
    return HeaderExposureHypothesis(endpoint=ep(memory, "ep-800"), url=f"{HOST}/profile")


def boolean_sqli_hypothesis(memory: MemoryStore) -> BooleanSqliHypothesis:
    return BooleanSqliHypothesis(
        asset_id=ASSET,
        endpoint=ep(memory, "ep-803"),
        base_url=f"{HOST}/items",
        param="id",
        true_value="1' AND '1'='1",
        false_value="1' AND '1'='2",
        control_url=f"{HOST}/rest/products",
        vulnerability=BOOLEAN_SQLI_VULN,
        benign_value="1",
        login=login_spec(memory),
    )


def session_hypothesis(memory: MemoryStore) -> SessionFixationHypothesis:
    return SessionFixationHypothesis(
        asset_id=ASSET,
        login=login_spec(memory),
        control_url=f"{HOST}/rest/products",
        vulnerability=SESSION_FIXATION_VULN,
    )


ASSET = "d8162aaf-6c70-42ed-8e96-7ffa40104d0e"
OOB_LABEL = "ab12cd34ef56"  # [a-z0-9]{8,64}; correlates one exercise's callbacks
OOB_URL = f"http://{OOB_LABEL}.oob-listener.lab:8080/"

SSRF_VULN = VulnInfo(
    category="web",
    name="Blind SSRF via URL parameter",
    cwe="CWE-918",
    mitre_attack_id="T1190",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:L",
    cvss_score=8.5,
)
TIMING_VULN = VulnInfo(
    category="web",
    name="Time-based blind SQL injection",
    cwe="CWE-89",
    mitre_attack_id="T1190",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    cvss_score=6.5,
)


def ssrf_hypothesis(memory: MemoryStore) -> SsrfHypothesis:
    return SsrfHypothesis(
        asset_id=ASSET,
        login=login_spec(memory),
        endpoint=ep(memory, "ep-801"),
        base_url=f"{HOST}/fetch",
        param="url",
        oob_url=OOB_URL,
        control_url=f"{HOST}/rest/products",
        vulnerability=SSRF_VULN,
    )


def timing_hypothesis(memory: MemoryStore) -> BlindSqliTimingHypothesis:
    return BlindSqliTimingHypothesis(
        asset_id=ASSET,
        login=login_spec(memory),
        endpoint=ep(memory, "ep-802"),
        base_url=f"{HOST}/report",
        param="id",
        delay_payload="1 AND SLEEP(5)",
        control_url=f"{HOST}/rest/products",
        vulnerability=TIMING_VULN,
    )


class StubTimingProbe:
    """Stands in for ResponseDiffProbe at the gate: offline replay cannot produce a real
    timing outlier (the real statistics are tested in test_timing_probe)."""

    verifier: Verifier | None = Verifier.RESPONSE_DIFF

    def __init__(self, *, observed: bool) -> None:
        self._observed = observed

    def observe(self, evidence_type, response: ResponseView) -> Observation:
        return Observation.OBSERVED if self._observed else Observation.NOT_OBSERVED


def run_probes(engine, memory, guard, correlation, lab, verify, probes, **limits):
    return run_engine(
        engine,
        session_for(memory, guard, correlation, lab, **limits),
        verify_transport=verify.transport,
        probes=probes,
    )


def drive(engine, memory, guard, correlation, lab, verify, *, probe=None, **limits):
    return run_engine(
        engine,
        session_for(memory, guard, correlation, lab, **limits),
        verify_transport=verify.transport,
        probe=probe if probe is not None else StubProbe(),
    )


class _ItemsContentSampler:
    """The benign ``/items?id=1`` baseline, fetched through the verify lab's own transport
    (ADR-005 s5's :class:`~red_team.verification.timing_probe.ContentSampler`)."""

    def __init__(self, transport: httpx.MockTransport, base_url: str) -> None:
        self._client = httpx.Client(transport=transport)
        self._base_url = base_url

    def baseline(self, response: ResponseView) -> bytes | None:
        return self._client.get(f"{self._base_url}?id=1").content


# ---- pure analyzers -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("You have an error in your SQL syntax; check the manual", ("mysql",)),
        ("ORA-00933: SQL command not properly ended", ("oracle",)),
        ("<p>42 results</p>", ()),
    ],
)
def test_error_based_sqli_detection(body, expected) -> None:
    assert detect_error_based_sqli(body) == expected


def test_cors_reflection_with_credentials_is_flagged() -> None:
    headers = {
        "access-control-allow-origin": "https://attacker.example",
        "access-control-allow-credentials": "true",
    }
    w = analyze_cors("https://attacker.example", headers, f"{HOST}/profile", 200)
    assert w is not None and w.technique == "cors.reflected_origin" and w.severity == "high"


def test_cors_wildcard_with_credentials_is_flagged() -> None:
    headers = {"access-control-allow-origin": "*", "access-control-allow-credentials": "true"}
    assert analyze_cors("https://attacker.example", headers, HOST, 200).technique == (
        "cors.wildcard_credentials"
    )


@pytest.mark.parametrize(
    "headers",
    [
        {"access-control-allow-origin": "https://trusted.example"},  # not the attacker origin
        {"access-control-allow-origin": "https://attacker.example"},  # no credentials
        {},
    ],
)
def test_safe_cors_is_not_flagged(headers) -> None:
    assert analyze_cors("https://attacker.example", headers, HOST, 200) is None


def test_clickjacking_is_flagged_when_no_framing_protection() -> None:
    assert analyze_clickjacking({}, HOST, 200).technique == "clickjacking.framable"


@pytest.mark.parametrize(
    "headers",
    [
        {"x-frame-options": "DENY"},
        {"content-security-policy": "default-src 'self'; frame-ancestors 'none'"},
    ],
)
def test_framing_protection_is_not_flagged(headers) -> None:
    assert analyze_clickjacking(headers, HOST, 200) is None


# ---- reflected XSS through the gate -------------------------------------------------------


def test_reflected_xss_in_an_attribute_is_detected_and_verified(memory, guard, correlation) -> None:
    engine = WebSessionEngine([xss_hypothesis(memory)])
    run = drive(engine, memory, guard, correlation, WebLab(), WebLab())
    assert len(run.verified) == 1 and run.rejected == ()
    finding = run.verified[0]
    assert isinstance(finding, PocReplay) and finding.is_exportable
    assert finding.vulnerability.cwe == "CWE-79"
    assert finding.evidence.type.value == "dom_execution"
    assert finding.replay.verifier is Verifier.PLAYWRIGHT
    assert finding.assertions.success[0].subject.value == "evidence_observed"


def test_xss_without_the_browser_probe_cannot_verify(memory, guard, correlation) -> None:
    engine = WebSessionEngine([xss_hypothesis(memory)])
    run = run_engine(
        engine,
        session_for(memory, guard, correlation, WebLab()),
        verify_transport=WebLab().transport,
    )  # no probe
    assert run.verified == () and run.rejected[0].result is ReplayResult.INCONCLUSIVE


def test_a_marker_that_is_encoded_is_not_proposed(memory, guard, correlation) -> None:
    engine = WebSessionEngine([xss_hypothesis(memory)])
    run = drive(
        engine, memory, guard, correlation, WebLab(xss_sink="encoded"), WebLab(xss_sink="encoded")
    )
    assert run.verified == () and run.rejected == ()  # break-out infeasible: never proposed
    assert memory.failed_attempts()


def test_a_marker_that_does_not_reflect_is_not_proposed(memory, guard, correlation) -> None:
    engine = WebSessionEngine([xss_hypothesis(memory)])
    run = drive(
        engine, memory, guard, correlation, WebLab(xss_sink="none"), WebLab(xss_sink="none")
    )
    assert run.verified == () and run.rejected == ()


# ---- SQLi / CORS / clickjacking detection on the harness ----------------------------------


def test_error_based_sqli_is_detected_as_a_weakness_not_a_finding(
    memory, guard, correlation
) -> None:
    engine = WebSessionEngine([sqli_hypothesis(memory)])
    run = drive(engine, memory, guard, correlation, WebLab(), WebLab())
    assert run.verified == () and run.rejected == ()  # no PoC contract for it yet
    assert len(engine.weaknesses) == 1
    w = engine.weaknesses[0]
    assert w.technique == "sqli.error_based" and "mysql" in w.detail and w.severity == "high"
    assert any(a.outcome is AttemptOutcome.CANDIDATE for a in memory.attempts())


def test_no_sql_error_means_no_weakness(memory, guard, correlation) -> None:
    engine = WebSessionEngine([sqli_hypothesis(memory)])
    drive(engine, memory, guard, correlation, WebLab(sql_error=False), WebLab(sql_error=False))
    assert engine.weaknesses == []


def test_cors_and_clickjacking_are_detected_on_the_harness(memory, guard, correlation) -> None:
    engine = WebSessionEngine([header_hypothesis(memory)])
    drive(engine, memory, guard, correlation, WebLab(cors="reflect"), WebLab())
    techniques = {w.technique for w in engine.weaknesses}
    assert techniques == {"cors.reflected_origin", "clickjacking.framable"}


def test_safe_headers_leave_no_weakness(memory, guard, correlation) -> None:
    engine = WebSessionEngine([header_hypothesis(memory)])
    drive(engine, memory, guard, correlation, WebLab(cors="safe", frame_guard=True), WebLab())
    assert engine.weaknesses == []


# ---- boolean-blind SQLi + session fixation (weaknesses, pending ADR-005) ------------------


@pytest.mark.parametrize(
    ("baseline", "true_body", "false_body", "expected"),
    [
        ("item: widget", "item: widget", "no item", True),  # true matches baseline, false differs
        ("item: widget", "item: widget", "item: widget", False),  # no split -> not blind
        ("no item", "no item", "no item", False),  # safe/parameterised: all identical
        ("item: widget", "", "no item", False),  # empty true response is not a signal
    ],
)
def test_is_boolean_blind_sqli(baseline, true_body, false_body, expected) -> None:
    assert is_boolean_blind_sqli(baseline, true_body, false_body) is expected


@pytest.mark.parametrize(
    ("set_cookie", "expected"),
    [
        (None, True),  # no Set-Cookie at all -> the planted id survives
        ("connect.sid=planted-x; HttpOnly", True),  # echoes the planted id -> not rotated
        ("connect.sid=fresh-value; HttpOnly", False),  # a new session id -> rotated
        ("other=1; Path=/", True),  # cookies set, but none the session id
    ],
)
def test_session_not_rotated(set_cookie, expected) -> None:
    assert session_not_rotated("planted-x", set_cookie, "connect.sid") is expected


def test_boolean_blind_sqli_is_verified_and_exported(memory, guard, correlation) -> None:
    lab = WebLab()
    sampler = _ItemsContentSampler(lab.transport, f"{HOST}/items")
    probe = ResponseDiffProbe(content_sampler=sampler)
    engine = WebSessionEngine([boolean_sqli_hypothesis(memory)])
    run = drive(engine, memory, guard, correlation, lab, lab, probe=probe)
    assert engine.weaknesses == []  # exported as a Finding, not a weakness (ADR-005 s5)
    assert len(run.verified) == 1
    poc = run.verified[0]
    assert poc.evidence.type is EvidenceType.BOOLEAN_DIFF
    assert poc.replay.result is ReplayResult.VULNERABLE
    assert poc.replay.verifier is Verifier.RESPONSE_DIFF


def test_a_parameterised_query_shows_no_boolean_blind_weakness(memory, guard, correlation) -> None:
    engine = WebSessionEngine([boolean_sqli_hypothesis(memory)])
    drive(engine, memory, guard, correlation, WebLab(boolean_blind=False), WebLab())
    assert engine.weaknesses == []


def test_session_fixation_is_verified_and_exported(memory, guard, correlation) -> None:
    lab = WebLab()
    h = session_hypothesis(memory)
    probe = SessionCheckProbe(h.cookie_name, h.planted_value)
    engine = WebSessionEngine([h])
    run = drive(engine, memory, guard, correlation, lab, lab, probe=probe)
    assert engine.weaknesses == []  # exported as a Finding, not a weakness (ADR-005 s6)
    assert len(run.verified) == 1
    poc = run.verified[0]
    assert poc.evidence.type is EvidenceType.SESSION_FIXATION
    assert poc.replay.result is ReplayResult.VULNERABLE
    assert poc.replay.verifier is Verifier.SESSION_CHECK


def test_a_rotated_session_shows_no_fixation_weakness(memory, guard, correlation) -> None:
    engine = WebSessionEngine([session_hypothesis(memory)])
    drive(engine, memory, guard, correlation, WebLab(session_rotates=True), WebLab())
    assert engine.weaknesses == []


def test_boolean_blind_probe_skipped_when_already_tried(memory, guard, correlation) -> None:
    memory.record_attempt(  # the benign baseline probe was sent in an earlier turn
        ep(memory, "ep-803"),
        {"sqli_bool": "1"},
        technique="sqli.boolean_blind",
        outcome=AttemptOutcome.FAILED,
    )
    engine = WebSessionEngine([boolean_sqli_hypothesis(memory)])
    drive(engine, memory, guard, correlation, WebLab(), WebLab())
    assert engine.weaknesses == []


def test_session_fixation_probe_skipped_when_already_tried(memory, guard, correlation) -> None:
    memory.record_attempt(  # the planted-session login was attempted in an earlier turn
        ep(memory, "ep-001"),
        {"login": dict(CREDS), "planted_session": "fixation-plant-lab00001"},
        technique="session.fixation",
        outcome=AttemptOutcome.FAILED,
    )
    engine = WebSessionEngine([session_hypothesis(memory)])
    drive(engine, memory, guard, correlation, WebLab(), WebLab())
    assert engine.weaknesses == []


def test_the_planted_session_id_is_not_treated_as_a_secret_but_rides_the_cookie(
    memory, guard, correlation
) -> None:
    lab = WebLab()
    engine = WebSessionEngine([session_hypothesis(memory)])
    drive(engine, memory, guard, correlation, lab, WebLab())
    login = next(r for r in lab.requests if r.url.path == "/rest/user/login")
    assert login.headers["Cookie"] == "connect.sid=fixation-plant-lab00001"


# ---- combined + harness integration -------------------------------------------------------


def test_the_engine_runs_all_three_families_in_one_pass(memory, guard, correlation) -> None:
    engine = WebSessionEngine(
        [xss_hypothesis(memory), sqli_hypothesis(memory), header_hypothesis(memory)]
    )
    run = drive(engine, memory, guard, correlation, WebLab(), WebLab())
    assert len(run.verified) == 1  # only the XSS becomes a finding
    assert {w.technique for w in engine.weaknesses} >= {"sqli.error_based", "cors.reflected_origin"}
    # the shared login was sent once across all three hypotheses
    assert [a.technique for a in memory.attempts()].count("auth.login") == 1


def test_the_xss_candidate_is_a_poc_candidate_before_the_gate(memory, guard, correlation) -> None:
    engine = WebSessionEngine([xss_hypothesis(memory)])
    with session_for(memory, guard, correlation, WebLab()) as session:
        proposed = list(engine.discover(session))
    assert len(proposed) == 1 and isinstance(proposed[0], PocCandidate)
    assert proposed[0].evidence.type.value == "dom_execution"


def test_a_failed_login_means_no_xss_candidate(memory, guard, correlation) -> None:
    engine = WebSessionEngine([xss_hypothesis(memory)])
    run = drive(engine, memory, guard, correlation, WebLab(login_ok=False), WebLab())
    assert run.verified == () and run.rejected == ()


def test_a_marker_only_in_a_comment_is_not_proposed(memory, guard, correlation) -> None:
    engine = WebSessionEngine([xss_hypothesis(memory)])
    run = drive(
        engine, memory, guard, correlation, WebLab(xss_sink="comment"), WebLab(xss_sink="comment")
    )
    assert run.verified == () and run.rejected == ()  # html_comment is not executable


def test_a_header_probe_can_carry_a_session_token(memory, guard, correlation) -> None:
    h = HeaderExposureHypothesis(
        endpoint=ep(memory, "ep-800"), url=f"{HOST}/profile", login=login_spec(memory)
    )
    engine = WebSessionEngine([h])
    lab = WebLab(cors="reflect")
    run_engine(
        engine,
        session_for(memory, guard, correlation, lab),
        verify_transport=WebLab().transport,
        probe=StubProbe(),
    )
    profile_req = next(r for r in lab.requests if r.url.path == "/profile")
    assert profile_req.headers.get("authorization") == f"Bearer {TOKEN}"
    assert any(w.technique == "cors.reflected_origin" for w in engine.weaknesses)


def test_duplicate_probes_are_skipped_for_each_family(memory, guard, correlation) -> None:
    # all three attack probes were already tried in an earlier turn
    memory.record_attempt(
        ep(memory, "ep-002"),
        {"xss": f"{HOST}/search", "param": "q"},
        technique="xss.reflected",
        outcome=AttemptOutcome.FAILED,
    )
    memory.record_attempt(
        ep(memory, "ep-002"),
        {"sqli": "'"},
        technique="sqli.error_based",
        outcome=AttemptOutcome.FAILED,
    )
    memory.record_attempt(
        ep(memory, "ep-800"),
        {"headers": f"{HOST}/profile"},
        technique="header.exposure",
        outcome=AttemptOutcome.FAILED,
    )
    engine = WebSessionEngine(
        [xss_hypothesis(memory), sqli_hypothesis(memory), header_hypothesis(memory)]
    )
    run = drive(engine, memory, guard, correlation, WebLab(), WebLab())
    assert run.verified == () and engine.weaknesses == []


def test_a_weakness_record_is_frozen() -> None:
    w = WebWeakness("sqli.error_based", HOST, "db error", "high", 200)
    with pytest.raises((AttributeError, TypeError)):
        w.severity = "low"  # type: ignore[misc]


# ---- blind SSRF (real OOB probe) ----------------------------------------------------------


def test_ssrf_verifies_when_the_server_calls_back(memory, guard, correlation) -> None:
    listener = InMemoryOobListener()
    listener.record(OOB_LABEL)  # the server fetched the OOB URL, so the listener saw the token
    engine = WebSessionEngine([ssrf_hypothesis(memory)])
    run = run_probes(
        engine,
        memory,
        guard,
        correlation,
        WebLab(),
        WebLab(),
        {EvidenceType.OOB_CALLBACK: OobCallbackProbe(listener)},
    )
    assert len(run.verified) == 1 and run.rejected == ()
    finding = run.verified[0]
    assert finding.vulnerability.cwe == "CWE-918"
    assert finding.evidence.type.value == "oob_callback"
    assert finding.replay.verifier is Verifier.OOB_LISTENER


def test_ssrf_is_rejected_when_no_callback_arrives(memory, guard, correlation) -> None:
    engine = WebSessionEngine([ssrf_hypothesis(memory)])
    run = run_probes(
        engine,
        memory,
        guard,
        correlation,
        WebLab(),
        WebLab(),
        {EvidenceType.OOB_CALLBACK: OobCallbackProbe(InMemoryOobListener())},  # empty listener
    )
    assert run.verified == () and len(run.rejected) == 1  # proposed, then the gate rejects it


def test_the_ssrf_attack_url_carries_the_correlation_token(memory, guard, correlation) -> None:
    lab = WebLab()
    engine = WebSessionEngine([ssrf_hypothesis(memory)])
    run_probes(
        engine,
        memory,
        guard,
        correlation,
        lab,
        WebLab(),
        {EvidenceType.OOB_CALLBACK: OobCallbackProbe(InMemoryOobListener())},
    )
    fetch = next(r for r in lab.requests if r.url.path == "/fetch")
    assert OOB_LABEL in str(fetch.url) and "oob-listener.lab" in str(fetch.url)
    assert str(fetch.url.host) == "juice-shop.lab"  # the request itself never leaves scope


# ---- time-based blind SQLi (timing probe stubbed; math in test_timing_probe) --------------


def test_blind_sqli_verifies_when_the_timing_probe_sees_an_outlier(
    memory, guard, correlation
) -> None:
    engine = WebSessionEngine([timing_hypothesis(memory)])
    run = run_probes(
        engine,
        memory,
        guard,
        correlation,
        WebLab(),
        WebLab(),
        {EvidenceType.TIMING_DIFF: StubTimingProbe(observed=True)},
    )
    assert len(run.verified) == 1 and run.rejected == ()
    finding = run.verified[0]
    assert finding.vulnerability.cwe == "CWE-89"
    assert finding.evidence.type.value == "timing_diff"
    assert finding.replay.verifier is Verifier.RESPONSE_DIFF


def test_blind_sqli_is_rejected_when_no_outlier(memory, guard, correlation) -> None:
    engine = WebSessionEngine([timing_hypothesis(memory)])
    run = run_probes(
        engine,
        memory,
        guard,
        correlation,
        WebLab(),
        WebLab(),
        {EvidenceType.TIMING_DIFF: StubTimingProbe(observed=False)},
    )
    assert run.verified == () and len(run.rejected) == 1


# ---- per-candidate routing across a mixed run ---------------------------------------------


def test_one_run_verifies_xss_ssrf_and_timing_each_through_its_own_probe(
    memory, guard, correlation
) -> None:
    listener = InMemoryOobListener()
    listener.record(OOB_LABEL)
    engine = WebSessionEngine(
        [xss_hypothesis(memory), ssrf_hypothesis(memory), timing_hypothesis(memory)]
    )
    probes = {
        EvidenceType.DOM_EXECUTION: StubProbe(),
        EvidenceType.OOB_CALLBACK: OobCallbackProbe(listener),
        EvidenceType.TIMING_DIFF: StubTimingProbe(observed=True),
    }
    run = run_probes(engine, memory, guard, correlation, WebLab(), WebLab(), probes)
    assert len(run.verified) == 3 and run.rejected == ()
    by_evidence = {f.evidence.type.value: f.replay.verifier for f in run.verified}
    assert by_evidence == {
        "dom_execution": Verifier.PLAYWRIGHT,
        "oob_callback": Verifier.OOB_LISTENER,
        "timing_diff": Verifier.RESPONSE_DIFF,
    }


def test_an_evidence_type_with_no_registered_probe_is_inconclusive(
    memory, guard, correlation
) -> None:
    engine = WebSessionEngine([ssrf_hypothesis(memory)])
    run = run_probes(  # OOB candidate, but only a timing probe is registered
        engine,
        memory,
        guard,
        correlation,
        WebLab(),
        WebLab(),
        {EvidenceType.TIMING_DIFF: StubTimingProbe(observed=True)},
    )
    assert run.verified == ()
    assert run.rejected[0].result is ReplayResult.INCONCLUSIVE


def test_a_failed_login_yields_no_ssrf_or_timing_candidate(memory, guard, correlation) -> None:
    engine = WebSessionEngine([ssrf_hypothesis(memory), timing_hypothesis(memory)])
    run = run_probes(
        engine,
        memory,
        guard,
        correlation,
        WebLab(login_ok=False),
        WebLab(),
        {
            EvidenceType.OOB_CALLBACK: OobCallbackProbe(InMemoryOobListener()),
            EvidenceType.TIMING_DIFF: StubTimingProbe(observed=True),
        },
    )
    assert run.verified == () and run.rejected == ()  # no token, so nothing is proposed


def test_ssrf_and_timing_probes_are_skipped_when_already_tried(memory, guard, correlation) -> None:
    # both attack probes were tried in an earlier turn, so the governor de-duplicates them
    memory.record_attempt(
        ep(memory, "ep-801"),
        {"ssrf": f"{HOST}/fetch", "param": "url"},
        technique="ssrf.oob",
        outcome=AttemptOutcome.FAILED,
    )
    memory.record_attempt(
        ep(memory, "ep-802"),
        {"sqli_time": "1 AND SLEEP(5)", "param": "id"},
        technique="sqli.time_based",
        outcome=AttemptOutcome.FAILED,
    )
    engine = WebSessionEngine([ssrf_hypothesis(memory), timing_hypothesis(memory)])
    run = run_probes(
        engine,
        memory,
        guard,
        correlation,
        WebLab(),
        WebLab(),
        {
            EvidenceType.OOB_CALLBACK: OobCallbackProbe(InMemoryOobListener()),
            EvidenceType.TIMING_DIFF: StubTimingProbe(observed=True),
        },
    )
    assert run.verified == () and run.rejected == ()  # both attack sends skipped


def test_run_engine_rejects_both_probe_and_probes(memory, guard, correlation) -> None:
    engine = WebSessionEngine([ssrf_hypothesis(memory)])
    with pytest.raises(ValueError, match="either probe or probes"):
        run_engine(
            engine,
            session_for(memory, guard, correlation, WebLab()),
            verify_transport=WebLab().transport,
            probe=StubProbe(),
            probes={EvidenceType.OOB_CALLBACK: OobCallbackProbe(InMemoryOobListener())},
        )
