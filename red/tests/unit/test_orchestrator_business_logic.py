"""M02-03 business-logic engine: detection + the verify-then-promote gate. Offline only.

A synthetic lab serves a login plus object/rule endpoints; the engine probes it through
the harness and proposes candidates, which run_engine replays and promotes only when the
flaw holds. One test confirms the engine reproduces the shared IDOR fixture end to end.
"""

from __future__ import annotations

import json

import httpx
import pytest

from red_team.models.asm import AttackSurfaceMap, Endpoint
from red_team.models.poc import PocCandidate, PocReplay, ReplayResult, Verifier
from red_team.orchestrator.business_logic import (
    BusinessLogicEngine,
    LoginSpec,
    ObjectAccessHypothesis,
    RuleBypassHypothesis,
    VulnInfo,
)
from red_team.orchestrator.engine import Session, run_engine
from red_team.orchestrator.governor import GovernorLimits, LoopGovernor
from red_team.orchestrator.memory import AttemptOutcome, MemoryStore
from red_team.reporting.secrets import SecretStore
from red_team.verification.jsonpath import MISSING
from tests.conftest import FIXTURE_DIR, FIXTURE_EXERCISE_RUN_ID, load_json

HOST = "http://juice-shop.lab:3000"
TOKEN = "eyJhbGciOiJub25lIn0." + "c3ludGhldGljLWxhYi10b2tlbg" * 2  # synthetic, never real
CREDS = {"email": "synthetic.alice@juice-shop.lab", "password": "lab-only-pass-1"}

IDOR_VULN = VulnInfo(
    category="business_logic",
    name="Horizontal IDOR on basket (login -> cross-account read chain)",
    cwe="CWE-639",
    mitre_attack_id="T1190",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    cvss_score=6.5,
)
PRIVESC_VULN = VulnInfo(
    category="business_logic",
    name="Vertical privilege escalation to admin users list",
    cwe="CWE-269",
    mitre_attack_id="T1068",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
    cvss_score=7.1,
)
TAMPER_VULN = VulnInfo(
    category="business_logic",
    name="Hidden price parameter tampering on basket item",
    cwe="CWE-472",
    mitre_attack_id="T1565",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
    cvss_score=6.5,
)


class BizLab:
    """A synthetic access-control lab. Flags switch individual flaws to their fixed state."""

    def __init__(
        self, *, idor_fixed: bool = False, privesc_fixed: bool = False, tamper_fixed: bool = False
    ) -> None:
        self.idor_fixed = idor_fixed
        self.privesc_fixed = privesc_fixed
        self.tamper_fixed = tamper_fixed
        self.requests: list[httpx.Request] = []
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path, method = request.url.path, request.method
        authed = request.headers.get("authorization") == f"Bearer {TOKEN}"
        if path == "/rest/user/login" and method == "POST":
            return httpx.Response(200, json={"authentication": {"token": TOKEN, "bid": 1}})
        if not authed:
            return httpx.Response(401, json={"error": "unauthorized"})
        if path == "/rest/basket/1":  # the attacker's own basket (control)
            return httpx.Response(200, json={"data": {"UserId": 1}})
        if path == "/rest/basket/2":  # a basket owned by account B (horizontal IDOR)
            if self.idor_fixed:
                return httpx.Response(403, json={"error": "forbidden"})
            return httpx.Response(200, json={"data": {"UserId": 2}})
        if path == "/rest/admin/users":  # admin-only (vertical privilege escalation)
            if self.privesc_fixed:
                return httpx.Response(403, json={"error": "forbidden"})
            return httpx.Response(200, json={"role": "admin", "users": 3})
        if path == "/api/BasketItems" and method == "POST":  # price tampering
            body = json.loads(request.content or b"{}")
            if self.tamper_fixed:
                return httpx.Response(403, json={"error": "price is server-controlled"})
            return httpx.Response(201, json={"price": body.get("price"), "id": 7})
        return httpx.Response(404, json={"error": "missing"})


@pytest.fixture
def memory() -> MemoryStore:
    store = MemoryStore(FIXTURE_EXERCISE_RUN_ID, SecretStore())
    store.add_surface(AttackSurfaceMap.model_validate(load_json(FIXTURE_DIR / "asm_sample.json")))
    store.add_endpoint(
        Endpoint.model_validate(
            {"id": "ep-900", "url": f"{HOST}/rest/admin/users", "method": "GET", "source": "crawl"}
        )
    )
    return store


def session_for(memory: MemoryStore, guard, correlation, lab: BizLab, **limits) -> Session:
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


def idor_hypothesis(memory: MemoryStore) -> ObjectAccessHypothesis:
    return ObjectAccessHypothesis(
        asset_id="d8162aaf-6c70-42ed-8e96-7ffa40104d0e",
        technique="idor.horizontal",
        login=login_spec(memory),
        object_endpoint=ep(memory, "ep-003"),
        own_url=f"{HOST}/rest/basket/1",
        target_url=f"{HOST}/rest/basket/2",
        owner_path="$.data.UserId",
        own_value=1,
        vulnerability=IDOR_VULN,
    )


def privesc_hypothesis(memory: MemoryStore) -> ObjectAccessHypothesis:
    return ObjectAccessHypothesis(
        asset_id="d8162aaf-6c70-42ed-8e96-7ffa40104d0e",
        technique="privesc.vertical",
        login=login_spec(memory),
        object_endpoint=ep(memory, "ep-900"),
        own_url=f"{HOST}/rest/basket/1",
        target_url=f"{HOST}/rest/admin/users",
        owner_path="$.role",
        own_value="user",
        vulnerability=PRIVESC_VULN,
    )


def tamper_hypothesis(memory: MemoryStore) -> RuleBypassHypothesis:
    return RuleBypassHypothesis(
        asset_id="d8162aaf-6c70-42ed-8e96-7ffa40104d0e",
        technique="tamper.price",
        login=login_spec(memory),
        action_endpoint=ep(memory, "ep-004"),
        control_url=f"{HOST}/rest/basket/1",
        attack_url=f"{HOST}/api/BasketItems",
        attack_method="POST",
        attack_body={"ProductId": 1, "quantity": 1, "price": 0},
        accepted_path="$.price",
        rejected_value=0,
        vulnerability=TAMPER_VULN,
    )


def drive(
    engine: BusinessLogicEngine, memory, guard, correlation, lab: BizLab, verify: BizLab, **limits
):
    return run_engine(
        engine,
        session_for(memory, guard, correlation, lab, **limits),
        verify_transport=verify.transport,
    )


# ---- horizontal IDOR: reproduce the shared fixture ----------------------------------------


def test_the_engine_reproduces_the_idor_fixture_through_the_gate(
    memory, guard, correlation
) -> None:
    engine = BusinessLogicEngine([idor_hypothesis(memory)])
    run = drive(engine, memory, guard, correlation, BizLab(), BizLab())
    assert run.engine == "business-logic" and run.stopped is None and run.rejected == ()
    assert len(run.verified) == 1
    finding = run.verified[0]
    assert isinstance(finding, PocReplay) and finding.is_exportable

    fixture = PocReplay.model_validate(load_json(FIXTURE_DIR / "poc_chain_idor.json"))
    # same classification, chain shape, assertions, evidence and verdict as the fixture
    assert finding.vulnerability.cwe == fixture.vulnerability.cwe == "CWE-639"
    assert finding.vulnerability.category == fixture.vulnerability.category
    assert finding.vulnerability.mitre_attack_id == fixture.vulnerability.mitre_attack_id
    assert [(s.method.value, s.url) for s in finding.steps] == [
        (s.method.value, s.url) for s in fixture.steps
    ]
    assert finding.assertions.success == fixture.assertions.success
    assert finding.assertions.failure == fixture.assertions.failure
    assert finding.evidence.type == fixture.evidence.type
    assert finding.control_check.benign_request.url == fixture.control_check.benign_request.url
    assert finding.replay.result is ReplayResult.VULNERABLE
    assert finding.replay.verifier is Verifier.TWO_ACCOUNT


def test_the_engine_fingerprints_its_probes_in_memory(memory, guard, correlation) -> None:
    engine = BusinessLogicEngine([idor_hypothesis(memory)])
    drive(engine, memory, guard, correlation, BizLab(), BizLab())
    techniques = {a.technique for a in memory.attempts()}
    assert techniques == {"auth.login", "idor.horizontal"}
    assert any(a.outcome is AttemptOutcome.CANDIDATE for a in memory.attempts())


def test_a_patched_idor_target_yields_no_finding(memory, guard, correlation) -> None:
    engine = BusinessLogicEngine([idor_hypothesis(memory)])
    run = drive(
        engine, memory, guard, correlation, BizLab(idor_fixed=True), BizLab(idor_fixed=True)
    )
    assert run.verified == () and run.rejected == ()  # detection stops before proposing
    assert memory.failed_attempts()  # the cross-read was recorded as failed


# ---- vertical privilege escalation --------------------------------------------------------


def test_vertical_privilege_escalation_is_detected_and_verified(memory, guard, correlation) -> None:
    engine = BusinessLogicEngine([privesc_hypothesis(memory)])
    run = drive(engine, memory, guard, correlation, BizLab(), BizLab())
    assert len(run.verified) == 1
    finding = run.verified[0]
    assert finding.vulnerability.cwe == "CWE-269"
    assert finding.evidence.type.value == "cross_account"
    assert finding.replay.verifier is Verifier.TWO_ACCOUNT
    assert finding.steps[1].url == f"{HOST}/rest/admin/users"


def test_a_patched_admin_endpoint_yields_no_finding(memory, guard, correlation) -> None:
    engine = BusinessLogicEngine([privesc_hypothesis(memory)])
    run = drive(
        engine, memory, guard, correlation, BizLab(privesc_fixed=True), BizLab(privesc_fixed=True)
    )
    assert run.verified == () and run.rejected == ()


# ---- rule bypass: hidden price parameter tampering ----------------------------------------


def test_price_tampering_is_detected_and_verified_as_state_change(
    memory, guard, correlation
) -> None:
    engine = BusinessLogicEngine([tamper_hypothesis(memory)])
    run = drive(engine, memory, guard, correlation, BizLab(), BizLab())
    assert len(run.verified) == 1
    finding = run.verified[0]
    assert finding.vulnerability.cwe == "CWE-472"
    assert finding.evidence.type.value == "state_change"
    assert finding.replay.verifier is Verifier.STATE_CHECK
    assert finding.steps[1].method.value == "POST"
    assert finding.assertions.success[0].value == 0  # the tampered price was accepted


def test_a_server_enforced_price_yields_no_finding(memory, guard, correlation) -> None:
    engine = BusinessLogicEngine([tamper_hypothesis(memory)])
    run = drive(
        engine, memory, guard, correlation, BizLab(tamper_fixed=True), BizLab(tamper_fixed=True)
    )
    assert run.verified == () and run.rejected == ()


# ---- the gate still rejects a mismatch, and several hypotheses run together ----------------


def test_a_candidate_that_does_not_replay_vulnerable_is_rejected(
    memory, guard, correlation
) -> None:
    """Discovery sees the flaw, but the verification lab is patched: M04-03 rejects it."""
    engine = BusinessLogicEngine([idor_hypothesis(memory)])
    run = drive(engine, memory, guard, correlation, BizLab(), BizLab(idor_fixed=True))
    assert run.verified == ()
    assert len(run.rejected) == 1 and run.rejected[0].result is ReplayResult.PATCHED


def test_several_hypotheses_run_in_one_pass(memory, guard, correlation) -> None:
    engine = BusinessLogicEngine(
        [idor_hypothesis(memory), privesc_hypothesis(memory), tamper_hypothesis(memory)]
    )
    run = drive(engine, memory, guard, correlation, BizLab(), BizLab())
    assert len(run.verified) == 3 and run.rejected == ()
    assert {f.vulnerability.cwe for f in run.verified} == {"CWE-639", "CWE-269", "CWE-472"}
    # one reasoning step per hypothesis; the shared login is sent once and reused
    assert run.steps == 3
    assert [a.technique for a in memory.attempts() if a.technique == "auth.login"] == ["auth.login"]


def test_a_failed_login_proposes_nothing(memory, guard, correlation) -> None:
    class DownLab(BizLab):
        def _handle(self, request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            return httpx.Response(503, text="maintenance")

    engine = BusinessLogicEngine([idor_hypothesis(memory)])
    run = drive(engine, memory, guard, correlation, DownLab(), BizLab())
    assert run.verified == () and run.rejected == ()
    assert [a.outcome for a in memory.attempts()] == [AttemptOutcome.ERROR]


def test_a_duplicate_object_probe_is_skipped_and_proposes_nothing(
    memory, guard, correlation
) -> None:
    # the agent already tried this exact cross-read in an earlier turn
    memory.record_attempt(
        ep(memory, "ep-003"),
        {"target": f"{HOST}/rest/basket/2"},
        technique="idor.horizontal",
        outcome=AttemptOutcome.FAILED,
    )
    run = drive(
        BusinessLogicEngine([idor_hypothesis(memory)]),
        memory,
        guard,
        correlation,
        BizLab(),
        BizLab(),
    )
    assert run.verified == () and run.rejected == ()


def test_a_duplicate_rule_probe_is_skipped_and_proposes_nothing(memory, guard, correlation) -> None:
    memory.record_attempt(
        ep(memory, "ep-004"),
        {"body": {"ProductId": 1, "quantity": 1, "price": 0}, "url": f"{HOST}/api/BasketItems"},
        technique="tamper.price",
        outcome=AttemptOutcome.FAILED,
    )
    run = drive(
        BusinessLogicEngine([tamper_hypothesis(memory)]),
        memory,
        guard,
        correlation,
        BizLab(),
        BizLab(),
    )
    assert run.verified == () and run.rejected == ()


def test_a_non_json_or_unreadable_response_is_not_a_flaw(memory, guard, correlation) -> None:
    from types import SimpleNamespace

    from red_team.orchestrator.business_logic import _read

    assert _read(SimpleNamespace(body="<html>not json</html>"), "$.data.UserId") is MISSING
    assert _read(SimpleNamespace(body='{"a": 1}'), "notapath") is MISSING
    assert _read(SimpleNamespace(body='{"a": {"b": 2}}'), "$.a.b") == 2


def test_the_candidates_are_poc_candidates_before_the_gate(memory, guard, correlation) -> None:
    engine = BusinessLogicEngine([idor_hypothesis(memory)])
    session = session_for(memory, guard, correlation, BizLab())
    with session:
        proposed = list(engine.discover(session))
    assert len(proposed) == 1 and isinstance(proposed[0], PocCandidate)
    assert proposed[0].replay.status.value == "unverified"
