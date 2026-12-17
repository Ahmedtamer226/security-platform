"""The ``poc_replay`` facade (the Red->Blue replay contract prototype).

Two things matter: it re-exports the *identical* objects from the verification core (so
there is no second implementation to drift), and a replay run through the facade gives the
same verdict as the core. Everything else is covered by the verification suite itself.
"""

from __future__ import annotations

import red_team.poc_replay as facade
from red_team import verification as core
from red_team.models.poc import PocReplay
from tests.unit.test_replay_engine import ReplayLab, verified


def test_the_facade_re_exports_the_core_objects_unchanged() -> None:
    # same object identity: the facade adds no logic, it only re-exports
    assert facade.replay is core.replay
    assert facade.plan_replay is core.plan_replay
    assert facade.ReplayOutcome is core.ReplayOutcome
    assert facade.Reason is core.Reason
    assert facade.ReplayPlanError is core.ReplayPlanError
    assert facade.poc_digest is core.poc_digest
    assert facade.EvidenceProbe is core.EvidenceProbe
    assert facade.NoEvidenceProbe is core.NoEvidenceProbe
    assert facade.Observation is core.Observation
    assert facade.ResponseView is core.ResponseView
    assert facade.PocReplay is PocReplay


def test_the_facade_exposes_only_the_replay_contract() -> None:
    # the promotion gate and the internal helpers stay Red-internal
    for hidden in ("promote", "PROBE_EVIDENCE", "parse_json_path", "Verdict"):
        assert not hasattr(facade, hidden), hidden


def test_a_replay_through_the_facade_matches_the_core(guard) -> None:
    poc = verified("poc_chain_idor")  # verifies on assertions alone, no probe needed
    facade.plan_replay(poc)  # the contract's validate step accepts a real verified PoC
    through_facade = facade.replay(poc, guard=guard, transport=ReplayLab().transport)
    through_core = core.replay(poc, guard=guard, transport=ReplayLab().transport)
    assert isinstance(through_facade, facade.ReplayOutcome)
    assert through_facade.result == through_core.result  # identical behaviour, one implementation
