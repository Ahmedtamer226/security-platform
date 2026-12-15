"""M03-03 multi-step attack chain planner. Offline.

The planner matches capability dataflow between weaknesses; the composer wires the winning
path into one PoC. The end-to-end test runs a composed two-weakness chain (an authed info
leak of a victim reset token, reused to take the account over) through the real R1 gate:
it verifies only because both links fire on replay, and breaking either link breaks it.
"""

from __future__ import annotations

import json

import httpx
import pytest

from red_team.models.asm import Endpoint
from red_team.models.poc import PocReplay, ReplayResult, Verifier
from red_team.orchestrator.business_logic import LoginSpec, VulnInfo
from red_team.orchestrator.chain_planner import (
    ChainLink,
    ChainPlan,
    ChainPlanError,
    LinkStep,
    compose_chain,
    composed_chains,
    plan_chains,
)
from red_team.verification import promote
from tests.conftest import FIXTURE_EXERCISE_RUN_ID
from tests.unit.test_replay_engine import run

HOST = "http://juice-shop.lab:3000"
TOKEN = "eyJhbGciOiJIUzI1NiJ9." + "c3ludGhldGljLWxhYi1zZXNz" * 2  # synthetic attacker session
VICTIM_TOKEN = "rst-" + "victim-reset-9f3a"  # the leaked victim reset token (synthetic)
CREDS = {"email": "synthetic.attacker@juice-shop.lab", "password": "lab-only-pass-1"}

LEAK_VULN = VulnInfo(
    category="web",
    name="IDOR info leak of a victim password-reset token",
    cwe="CWE-639",
    mitre_attack_id="T1190",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    cvss_score=6.5,
)
TAKEOVER_VULN = VulnInfo(
    category="web",
    name="Account takeover via a leaked reset token",
    cwe="CWE-640",
    mitre_attack_id="T1556",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    cvss_score=8.1,
)


def login_spec() -> LoginSpec:
    endpoint = Endpoint.model_validate(
        {"id": "ep-001", "url": f"{HOST}/rest/user/login", "method": "POST", "source": "har"}
    )
    return LoginSpec(endpoint, CREDS, "$.authentication.token")


def leak_link() -> ChainLink:
    return ChainLink(
        name="reset_leak",
        technique="idor.reset_token_leak",
        requires=frozenset({"token"}),
        grants=frozenset({"victim_reset_token"}),
        step=LinkStep(
            method="GET",
            url=f"{HOST}/leak?user=victim",
            expected_status=200,
            headers={"Authorization": "Bearer {{cap:token}}"},
            expected_json_path="$.resetToken",
            extract={"victim_reset_token": "$.resetToken"},
        ),
        vulnerability=LEAK_VULN,
    )


def takeover_link() -> ChainLink:
    return ChainLink(
        name="account_takeover",
        technique="takeover.reset_confirm",
        requires=frozenset({"victim_reset_token"}),
        grants=frozenset({"victim_account_access"}),
        step=LinkStep(
            method="POST",
            url=f"{HOST}/confirm",
            expected_status=200,
            headers={"Content-Type": "application/json"},
            body={"token": "{{cap:victim_reset_token}}", "newPassword": "lab-new-pass"},
            expected_json_path="$.userId",
        ),
        vulnerability=TAKEOVER_VULN,
        success=(("json_path_value", "ne", "attacker", "$.userId"),),
        failure=(("status", "eq", 403, None),),
        evidence_type="cross_account",
        evidence_detail="synthetic fixture: a leaked reset token seized the victim account",
    )


class ChainLab:
    """A lab that exhibits the leak->takeover chain. Flags fix each link independently."""

    def __init__(self, *, leak_fixed: bool = False, takeover_fixed: bool = False) -> None:
        self.leak_fixed = leak_fixed
        self.takeover_fixed = takeover_fixed
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        authed = request.headers.get("authorization") == f"Bearer {TOKEN}"
        if path == "/rest/user/login" and method == "POST":
            return httpx.Response(200, json={"authentication": {"token": TOKEN}})
        if path == "/me" and method == "GET":  # control: attacker's own session
            return httpx.Response(200 if authed else 401, json={"user": "attacker"})
        if path == "/leak" and method == "GET":
            if not authed:
                return httpx.Response(401, json={"error": "unauthorized"})
            if self.leak_fixed:
                return httpx.Response(403, json={"error": "forbidden"})
            return httpx.Response(200, json={"resetToken": VICTIM_TOKEN})
        if path == "/confirm" and method == "POST":
            if self.takeover_fixed:
                return httpx.Response(403, json={"error": "forbidden"})
            body = json.loads(request.content or b"{}")
            if body.get("token") == VICTIM_TOKEN:
                return httpx.Response(200, json={"userId": "victim", "ok": True})
            return httpx.Response(400, json={"error": "bad token"})
        return httpx.Response(404, json={"error": "missing"})


def compose():
    [plan] = plan_chains([takeover_link(), leak_link()], goals=frozenset({"victim_account_access"}))
    return compose_chain(
        plan,
        asset_id="d8162aaf-6c70-42ed-8e96-7ffa40104d0e",
        exercise_run_id=FIXTURE_EXERCISE_RUN_ID,
        login=login_spec(),
        control_url=f"{HOST}/me",
    )


# ---- planning -----------------------------------------------------------------------------


def test_the_planner_orders_links_by_dataflow() -> None:
    # links handed in the wrong order; the planner finds leak-before-takeover
    plans = plan_chains([takeover_link(), leak_link()], goals=frozenset({"victim_account_access"}))
    assert len(plans) == 1
    assert plans[0].techniques == ("idor.reset_token_leak", "takeover.reset_confirm")
    assert plans[0].goal == "victim_account_access"


def test_an_unreachable_goal_yields_no_chain() -> None:
    assert plan_chains([leak_link()], goals=frozenset({"victim_account_access"})) == []


def test_a_single_weakness_is_not_a_chain() -> None:
    # leak alone grants a goal, but a chain needs two links, so min_length excludes it
    assert plan_chains([leak_link()], goals=frozenset({"victim_reset_token"})) == []


def test_min_length_below_two_is_rejected() -> None:
    with pytest.raises(ValueError, match="at least two"):
        plan_chains([leak_link()], goals=frozenset({"x"}), min_length=1)


def test_a_link_adding_no_new_capability_is_not_appended() -> None:
    # a redundant link that only re-grants "token" can never advance a chain
    redundant = ChainLink(
        "redundant",
        "noop",
        frozenset({"token"}),
        frozenset({"token"}),
        LinkStep("GET", f"{HOST}/x", 200),
        LEAK_VULN,
    )
    plans = plan_chains(
        [redundant, leak_link(), takeover_link()], goals=frozenset({"victim_account_access"})
    )
    assert all("noop" not in p.techniques for p in plans)


def test_max_length_caps_the_search() -> None:
    # the goal needs two links, but a cap of one stops before any chain forms
    assert (
        plan_chains(
            [leak_link(), takeover_link()],
            goals=frozenset({"victim_account_access"}),
            max_length=1,
        )
        == []
    )


# ---- composition --------------------------------------------------------------------------


def test_compose_wires_steps_placeholders_and_chain_nodes() -> None:
    composed = compose()
    poc = composed.candidate
    assert [s.step_id for s in poc.steps] == ["s1", "s2", "s3"]
    leak_step = next(s for s in poc.steps if s.step_id == "s2")
    confirm_step = next(s for s in poc.steps if s.step_id == "s3")
    assert leak_step.headers["Authorization"] == "Bearer {{s1.token}}"
    assert leak_step.depends_on == ["s1"]
    assert leak_step.extract == {"victim_reset_token": "$.resetToken"}
    reused = confirm_step.body["token"]  # the leaked value flows into the takeover body
    assert reused == "{{s2.victim_reset_token}}"
    assert confirm_step.depends_on == ["s2"]
    assert poc.evidence.type.value == "cross_account"
    assert poc.auth.login_step == "s1"
    assert [(n.poc_step_id, n.order, n.technique) for n in composed.chain] == [
        ("s2", 1, "idor.reset_token_leak"),
        ("s3", 2, "takeover.reset_confirm"),
    ]


def test_compose_rewrites_placeholders_deep_in_a_nested_body() -> None:
    nested = ChainLink(
        name="nested",
        technique="t.nested",
        requires=frozenset({"token"}),
        grants=frozenset({"done"}),
        step=LinkStep(
            method="POST",
            url=f"{HOST}/n",
            expected_status=200,
            headers={"Content-Type": "application/json"},
            body={
                "outer": {"auth": "Bearer {{cap:token}}"},  # nested mapping
                "items": ["literal", {"inner": "{{cap:token}}"}],  # list with a nested mapping
                "count": 3,  # non-string scalars pass through untouched
                "flag": True,
            },
        ),
        vulnerability=TAKEOVER_VULN,
        success=(("status", "eq", 200, None),),
        failure=(("status", "eq", 403, None),),
        evidence_type="state_change",
    )
    composed = compose_chain(
        ChainPlan((nested,), goal="done"),
        asset_id="d8162aaf-6c70-42ed-8e96-7ffa40104d0e",
        exercise_run_id=FIXTURE_EXERCISE_RUN_ID,
        login=login_spec(),
        control_url=f"{HOST}/me",
    )
    body = composed.candidate.steps[1].body
    assert body["outer"]["auth"] == "Bearer {{s1.token}}"
    assert body["items"] == ["literal", {"inner": "{{s1.token}}"}]
    assert body["count"] == 3 and body["flag"] is True
    assert composed.candidate.steps[1].depends_on == ["s1"]


def test_compose_rejects_a_capability_no_step_produces() -> None:
    ghost = ChainLink(
        "ghost",
        "ghost",
        frozenset(),
        frozenset({"out"}),
        LinkStep("POST", f"{HOST}/g", 200, body={"x": "{{cap:nowhere}}"}),
        TAKEOVER_VULN,
    )
    plan = ChainPlan((ghost,), goal="out")
    with pytest.raises(ChainPlanError, match="produced by no earlier step"):
        compose_chain(
            plan,
            asset_id="d8162aaf-6c70-42ed-8e96-7ffa40104d0e",
            exercise_run_id=FIXTURE_EXERCISE_RUN_ID,
            login=login_spec(),
            control_url=f"{HOST}/me",
        )


def test_compose_rejects_a_chain_longer_than_the_poc_step_limit() -> None:
    links = tuple(
        ChainLink(
            f"L{i}",
            f"t{i}",
            frozenset(),
            frozenset({f"c{i}"}),
            LinkStep("GET", f"{HOST}/{i}", 200),
            TAKEOVER_VULN,
        )
        for i in range(10)
    )
    with pytest.raises(ChainPlanError, match="PoC limit"):
        compose_chain(
            ChainPlan(links, goal="c9"),
            asset_id="d8162aaf-6c70-42ed-8e96-7ffa40104d0e",
            exercise_run_id=FIXTURE_EXERCISE_RUN_ID,
            login=login_spec(),
            control_url=f"{HOST}/me",
        )


# ---- end to end through the R1 gate -------------------------------------------------------


def test_the_chain_verifies_only_because_both_links_fire(guard) -> None:
    composed = compose()
    outcome = run(composed.candidate, guard, ChainLab())
    assert outcome.result is ReplayResult.VULNERABLE
    promoted = promote(composed.candidate, outcome)
    assert isinstance(promoted, PocReplay)
    assert promoted.replay.result is ReplayResult.VULNERABLE
    assert promoted.replay.verifier is Verifier.TWO_ACCOUNT
    assert promoted.vulnerability.cwe == "CWE-640"  # the terminal (takeover) class
    assert len(composed.chain) == 2  # two interacting weaknesses


def test_a_broken_leak_link_breaks_the_chain(guard) -> None:
    outcome = run(compose().candidate, guard, ChainLab(leak_fixed=True))
    assert outcome.result is not ReplayResult.VULNERABLE


def test_a_broken_takeover_link_breaks_the_chain(guard) -> None:
    outcome = run(compose().candidate, guard, ChainLab(takeover_fixed=True))
    assert outcome.result is not ReplayResult.VULNERABLE


def test_composed_chains_plans_and_composes_in_one_call(guard) -> None:
    chains = list(
        composed_chains(
            [takeover_link(), leak_link()],
            asset_id="d8162aaf-6c70-42ed-8e96-7ffa40104d0e",
            exercise_run_id=FIXTURE_EXERCISE_RUN_ID,
            login=login_spec(),
            control_url=f"{HOST}/me",
            goals=frozenset({"victim_account_access"}),
        )
    )
    assert len(chains) == 1
    outcome = run(chains[0].candidate, guard, ChainLab())
    assert outcome.result is ReplayResult.VULNERABLE
