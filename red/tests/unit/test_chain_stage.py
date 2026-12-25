"""M03-03 chain stage: compose the campaign's verified PoCs into *interacting* weakness
chains and verify each through the same R1 gate.

The stage's own logic is tested here with an injected ``verify_chain`` (the live replay opens
real lab sockets and is exercised by ``red/lab/chain_attack.py`` + the promotion tests). The
properties that matter for honesty and safety:

* a *concatenation* of unrelated weaknesses that merely share a login is never presented as a
  chain -- it is rejected before any verification (:func:`has_dataflow`);
* a genuine dataflow chain (one weakness consuming what another produced) is composed and
  reaches verification;
* an unverified / non-issued outcome never becomes a Finding (verified-only, for chains too);
* the real single-weakness verified PoCs the campaign produces yield *no* genuine chain,
  because each derived link needs only the login token (the upstream limitation).
"""

from __future__ import annotations

from dataclasses import dataclass

from red_team.models.poc import CheckResult, PocReplay, ReplayResult
from red_team.orchestrator.chain_planner import ChainLink, LinkStep
from red_team.orchestrator.chain_stage import (
    INITIAL_CAPABILITIES,
    has_dataflow,
    run_chain_stage,
    verify_chains,
)
from red_team.verification import Verdict
from red_team.verification.replay import ReplayOutcome
from tests.conftest import FIXTURE_DIR, load_json
from tests.unit.test_orchestrator_chain_planner import (
    HOST,
    LEAK_VULN,
    leak_link,
    login_spec,
    takeover_link,
)

_SAMPLE = load_json(FIXTURE_DIR / "findings_sample.json")["poc"]
ASSET_ID = _SAMPLE["asset_id"]
RUN_ID = _SAMPLE["exercise_run_id"]
STAGE = {"asset_id": ASSET_ID, "exercise_run_id": RUN_ID, "control_url": f"{HOST}/rest/products"}


class _Spy:
    """Records the candidates handed to it and returns a fixed outcome."""

    def __init__(self, outcome: object) -> None:
        self.outcome = outcome
        self.calls: list[object] = []

    def __call__(self, candidate: object) -> object:
        self.calls.append(candidate)
        return self.outcome


@dataclass
class _Outcome:
    """A minimal outcome: the stage reads ``.result`` before it ever reaches promotion."""

    result: ReplayResult


def _unissued_vulnerable() -> ReplayOutcome:
    """A hand-built 'vulnerable' outcome: promotion refuses it (only replay may issue one)."""
    return ReplayOutcome(
        poc_id="poc-synthetic",
        poc_digest="deadbeef",
        result=ReplayResult.VULNERABLE,
        control_check=CheckResult.PASSED,
        auth_validated=True,
        target_reachable=True,
        reason=None,
        steps=(),
        success=(Verdict.HOLDS,),
        failure=(),
        evidence_verifier=None,
    )


def _flat_link(name: str, grant: str) -> ChainLink:
    """A self-contained weakness: needs only the login token, grants one new capability."""
    return ChainLink(
        name=name,
        technique=f"idor.{name}",
        requires=frozenset({"token"}),
        grants=frozenset({grant}),
        step=LinkStep(
            "GET",
            f"{HOST}/{name}",
            200,
            headers={"Authorization": "Bearer {{cap:token}}"},
            expected_json_path="$.ok",
        ),
        vulnerability=LEAK_VULN,
        success=(("status", "eq", 200, None),),
        failure=(("status", "eq", 401, None),),
        evidence_type="state_change",
        evidence_detail="synthetic self-contained weakness",
    )


# ---- the dataflow guard -------------------------------------------------------------------


def test_has_dataflow_rejects_a_concatenation_of_unrelated_weaknesses() -> None:
    links = [_flat_link("a", "capA"), _flat_link("b", "capB")]
    assert has_dataflow(links, initial=INITIAL_CAPABILITIES) is False


def test_has_dataflow_accepts_a_genuine_interacting_chain() -> None:
    # takeover requires victim_reset_token, which leak produces -- genuine dataflow
    assert has_dataflow([leak_link(), takeover_link()], initial=INITIAL_CAPABILITIES) is True


# ---- the stage ----------------------------------------------------------------------------


def test_concatenation_links_are_never_even_verified() -> None:
    spy = _Spy(_Outcome(ReplayResult.VULNERABLE))
    result = verify_chains(
        [_flat_link("a", "capA"), _flat_link("b", "capB")],
        login=login_spec(),
        verify_chain=spy,
        **STAGE,
    )
    assert spy.calls == []  # rejected by the dataflow guard before any replay
    assert result.concatenations_skipped >= 1
    assert result.findings == [] and result.verified == 0


def test_a_genuine_dataflow_chain_is_composed_and_reaches_verification() -> None:
    spy = _Spy(_Outcome(ReplayResult.INCONCLUSIVE))
    result = verify_chains(
        [leak_link(), takeover_link()], login=login_spec(), verify_chain=spy, **STAGE
    )
    assert len(spy.calls) == 1
    candidate = spy.calls[0]
    assert len(candidate.steps) == 3  # login s1 + leak s2 + takeover s3: depth-2 interacting chain
    assert result.unverified_skipped == 1
    assert result.findings == [] and result.verified == 0


def test_an_unverified_chain_never_becomes_a_finding() -> None:
    spy = _Spy(_unissued_vulnerable())  # 'vulnerable' but not issued by replay
    result = verify_chains(
        [leak_link(), takeover_link()], login=login_spec(), verify_chain=spy, **STAGE
    )
    assert len(spy.calls) == 1
    assert result.unverified_skipped == 1
    assert result.findings == [] and result.verified == 0


def test_real_verified_pocs_yield_no_genuine_chain() -> None:
    poc = PocReplay.model_validate(_SAMPLE)
    spy = _Spy(_Outcome(ReplayResult.VULNERABLE))
    result = run_chain_stage([poc], login=login_spec(), verify_chain=spy, **STAGE)
    assert result.links_derived == 1
    assert spy.calls == []  # one token-only link cannot form a >=2-link chain
    assert result.findings == [] and result.verified == 0


def test_no_login_and_empty_input_are_safe_noops() -> None:
    spy = _Spy(_Outcome(ReplayResult.VULNERABLE))
    assert run_chain_stage([], login=login_spec(), verify_chain=spy, **STAGE).findings == []
    poc = PocReplay.model_validate(_SAMPLE)
    result = run_chain_stage([poc], login=None, verify_chain=spy, **STAGE)
    assert result.findings == [] and spy.calls == []
