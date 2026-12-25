"""M03-03 Phase 1: unit tests for ``links_from_weaknesses`` (verified evidence -> ChainLinks).

Pure/offline. The happy path uses the real verified-PoC fixture (CWE-639 IDOR); the rest
mutate a copy of it to exercise every deterministic rule and every safe-rejection branch,
and prove the derived links compose into a chain of depth >= 2.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass

import pytest

from red_team.models.asm import Endpoint
from red_team.models.poc import PocReplay
from red_team.orchestrator.business_logic import LoginSpec
from red_team.orchestrator.chain_links import (
    GOAL_CAP_BY_EVIDENCE,
    TECHNIQUE_BY_CWE,
    LinkDerivation,
    links_from_weaknesses,
)
from red_team.orchestrator.chain_planner import ChainPlan, compose_chain, plan_chains
from tests.conftest import FIXTURE_DIR, load_json

SAMPLE = FIXTURE_DIR / "findings_sample.json"


def sample_poc_dict() -> dict:
    return copy.deepcopy(load_json(SAMPLE)["poc"])


def sample_poc() -> PocReplay:
    return PocReplay.model_validate(sample_poc_dict())


def login_spec() -> LoginSpec:
    endpoint = Endpoint.model_validate(
        {"id": "ep-001", "url": "http://juice-shop.lab:3000/rest/user/login",
         "method": "POST", "source": "har"}
    )
    return LoginSpec(endpoint, {"email": "a@b.c", "password": "x"}, "$.authentication.token")


# ---- happy path ---------------------------------------------------------------------------

def test_single_verified_poc_yields_one_link_from_evidence() -> None:
    d = links_from_weaknesses([sample_poc()])
    assert isinstance(d, LinkDerivation)
    assert d.skipped == ()
    assert len(d.links) == 1
    link = d.links[0]
    # technique from the explicit (category, cwe) table
    assert link.technique == TECHNIQUE_BY_CWE[("business_logic", "CWE-639")] == "idor.horizontal"
    # requires read off the evidence: the attack step consumed {{s1.token}}
    assert link.requires == frozenset({"token"})
    # grants: the goal capability mapped 1:1 from evidence.type cross_account
    assert link.grants == frozenset({GOAL_CAP_BY_EVIDENCE["cross_account"]})
    # the login-step placeholder was inverted to the planner's {{cap:...}} marker
    assert link.step.headers["Authorization"] == "Bearer {{cap:token}}"
    assert "{{s1." not in link.step.headers["Authorization"]
    # assertions/evidence/vulnerability copied from the verified PoC
    assert link.vulnerability.cwe == "CWE-639"
    assert link.evidence_type == "cross_account"
    assert any(op == "ne" for _subj, op, _val, _jp in link.success)


def test_grants_include_step_extract_keys() -> None:
    d = sample_poc_dict()
    d["steps"][1]["extract"] = {"victim_token": "$.data.token"}
    link = links_from_weaknesses([PocReplay.model_validate(d)]).links[0]
    assert "victim_token" in link.grants            # concrete, from the step's own extract
    assert "cross_account_read" in link.grants      # plus the evidence goal capability


# ---- depth >= 2 composition ---------------------------------------------------------------

def test_derived_link_composes_into_a_chain_of_depth_at_least_two() -> None:
    """login (s1) + the one derived attack link (s2) == a depth-2 chain: the two interacting
    weaknesses M03-03 asks for (authentication unlocks the attack), exactly as chain_attack.py
    composes its live PoC."""
    link = links_from_weaknesses([sample_poc()]).links[0]
    composed = compose_chain(
        ChainPlan(links=(link,), goal="cross_account_read"),
        asset_id="d8162aaf-6c70-42ed-8e96-7ffa40104d0e",
        exercise_run_id="66f67171-8704-4437-9b92-de4f9b4715af",
        login=login_spec(),
        control_url="http://juice-shop.lab:3000/rest/products/search?q=apple",
    )
    assert len(composed.candidate.steps) == 2          # s1 login + s2 attack == depth 2
    assert len(composed.chain) == 1
    # the capability marker was resolved back to the real login step id
    s2 = composed.candidate.steps[1]
    assert s2.headers["Authorization"] == "Bearer {{s1.token}}"


def test_single_derived_link_is_below_auto_discovery_min_length() -> None:
    """Limitation (honest): the planner's auto-discovery (plan_chains) needs >= 2 *links*.
    Independent single-weakness PoCs each only require `token`, so they do not chain into
    one another; each still composes with the login into the depth-2 PoC above."""
    link = links_from_weaknesses([sample_poc()]).links[0]
    assert plan_chains([link], goals=frozenset({"cross_account_read"})) == []


# ---- safe rejection -----------------------------------------------------------------------

def test_unsupported_cwe_is_skipped_not_guessed() -> None:
    d = sample_poc_dict()
    d["vulnerability"]["cwe"] = "CWE-79"  # not in the (business_logic, *) table
    out = links_from_weaknesses([PocReplay.model_validate(d)])
    assert out.links == ()
    assert len(out.skipped) == 1
    assert out.skipped[0][1] == "unsupported_technique:business_logic/CWE-79"


def test_multiple_attack_steps_are_rejected() -> None:
    d = sample_poc_dict()
    extra = copy.deepcopy(d["steps"][1])
    extra["step_id"] = "s3"
    extra["url"] = "http://juice-shop.lab:3000/rest/basket/3"
    d["steps"].append(extra)
    out = links_from_weaknesses([PocReplay.model_validate(d)])
    assert out.links == ()
    assert out.skipped[0][1] == "expected_one_attack_step:got_2"


def test_informational_weaknesses_never_become_links() -> None:
    @dataclass
    class FakeWeakness:
        technique: str
        endpoint_url: str

    out = links_from_weaknesses([], weaknesses=[FakeWeakness("sqli.error_based", "http://x/y")])
    assert out.links == ()
    assert out.skipped == (("sqli.error_based", "informational_weakness_no_verified_step"),)


def test_duplicate_links_are_deduplicated() -> None:
    out = links_from_weaknesses([sample_poc(), sample_poc()])
    assert len(out.links) == 1
    assert any(reason.startswith("duplicate_link:") for _id, reason in out.skipped)


def test_empty_input_is_empty_output() -> None:
    out = links_from_weaknesses([])
    assert out == LinkDerivation(links=(), skipped=())
