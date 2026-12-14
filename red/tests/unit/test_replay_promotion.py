"""R1 promotion gate: the only path from PocCandidate to a verified PocReplay."""

from __future__ import annotations

import ast
import copy
import dataclasses
import gc
import importlib
import pickle
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from red_team.models.poc import (
    CheckResult,
    PocCandidate,
    PocReplay,
    ReplayResult,
    ReplayStatus,
    Verifier,
)
from red_team.verification import (
    PROBE_EVIDENCE,
    Observation,
    PromotionError,
    ReplayOutcome,
    Verdict,
    is_issued,
    poc_digest,
    promote,
)
from tests.conftest import RED_ROOT
from tests.unit.test_replay_engine import ReplayLab, StubProbe, as_candidate, doc, run

engine = importlib.import_module("red_team.verification.replay")

NOW = datetime(2026, 12, 14, 9, 30, 15, 987654, tzinfo=UTC)


def at_now() -> datetime:
    return NOW


def vulnerable(candidate: PocCandidate, guard, **kw) -> ReplayOutcome:
    outcome = run(candidate, guard, ReplayLab(), **kw)
    assert outcome.result is ReplayResult.VULNERABLE
    return outcome


def engine_bug(outcome: ReplayOutcome, **changes) -> ReplayOutcome:
    """White-box: an outcome the engine itself issued wrongly (simulates a future bug)."""
    return engine._issue(dataclasses.replace(outcome, **changes))


# ---- successful promotion -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "probe", "verifier"),
    [
        ("poc_chain_idor", None, Verifier.TWO_ACCOUNT),
        ("poc_reflected_xss", StubProbe(), Verifier.PLAYWRIGHT),
    ],
)
def test_a_replayed_vulnerable_candidate_is_promoted(guard, name, probe, verifier) -> None:
    candidate = as_candidate(doc(name))
    promoted = promote(candidate, vulnerable(candidate, guard, probe=probe), now=at_now)
    assert isinstance(promoted, PocReplay) and promoted.is_exportable
    assert promoted.replay.status is ReplayStatus.VERIFIED
    assert promoted.replay.result is ReplayResult.VULNERABLE
    assert promoted.replay.verifier is verifier
    assert promoted.replay.control_check is CheckResult.PASSED
    assert promoted.control_check.result is CheckResult.PASSED
    assert promoted.control_check.auth_validated and promoted.control_check.target_reachable
    stamp = datetime(2026, 12, 14, 9, 30, 15, tzinfo=UTC)
    assert promoted.replay.verified_at == stamp and promoted.created_at == stamp
    # everything a replay executes is unchanged
    assert poc_digest(promoted) == poc_digest(candidate)
    assert promoted.steps == candidate.steps and promoted.evidence == candidate.evidence


def test_the_red_candidate_fixture_is_promoted_on_output_inspection(guard) -> None:
    candidate = PocCandidate.model_validate(doc("poc_unverified_candidate"))
    promoted = promote(candidate, vulnerable(candidate, guard), now=at_now)
    assert promoted.replay.verifier is Verifier.OUTPUT_INSPECTION


def test_the_timestamp_is_normalised_to_whole_utc_seconds(guard) -> None:
    candidate = as_candidate(doc("poc_chain_idor"))
    cairo = timezone(timedelta(hours=2))
    promoted = promote(
        candidate,
        vulnerable(candidate, guard),
        now=lambda: datetime(2026, 12, 14, 11, 0, 0, 500, tzinfo=cairo),
    )
    assert promoted.model_dump(mode="json")["created_at"] == "2026-12-14T09:00:00Z"


def test_the_default_clock_is_utc(guard) -> None:
    candidate = as_candidate(doc("poc_chain_idor"))
    promoted = promote(candidate, vulnerable(candidate, guard))
    assert promoted.created_at.tzinfo is not None
    assert abs((datetime.now(UTC) - promoted.created_at).total_seconds()) < 60


# ---- H1: provenance -----------------------------------------------------------------------


def _hand_built(candidate: PocCandidate) -> ReplayOutcome:
    return ReplayOutcome(
        str(candidate.poc_id),
        poc_digest(candidate),
        ReplayResult.VULNERABLE,
        CheckResult.PASSED,
        True,
        True,
        None,
        (),
        (Verdict.HOLDS,),
        (Verdict.FAILS,),
        None,
    )


def test_a_hand_built_outcome_is_refused_even_when_every_field_is_right(guard) -> None:
    candidate = as_candidate(doc("poc_chain_idor"))
    genuine = vulnerable(candidate, guard)
    forged = _hand_built(candidate)
    forged = dataclasses.replace(forged, steps=genuine.steps, failure=genuine.failure)
    assert forged == genuine  # equal by value...
    assert not is_issued(forged)  # ...but not the object the engine issued
    with pytest.raises(PromotionError, match="outcome_not_issued"):
        promote(candidate, forged)


@pytest.mark.parametrize(
    "forge",
    [
        lambda o: dataclasses.replace(o),
        lambda o: dataclasses.replace(o, result=ReplayResult.VULNERABLE, reason=None),
        copy.copy,
        copy.deepcopy,
        lambda o: pickle.loads(pickle.dumps(o)),  # noqa: S301 - our own object, round-tripped
    ],
    ids=["replace", "replace-result", "copy", "deepcopy", "pickle"],
)
def test_copies_of_a_genuine_outcome_are_refused(guard, forge) -> None:
    candidate = as_candidate(doc("poc_chain_idor"))
    genuine = vulnerable(candidate, guard)
    forged = forge(genuine)
    assert forged is not genuine and not is_issued(forged)
    with pytest.raises(PromotionError, match="outcome_not_issued"):
        promote(candidate, forged)
    assert is_issued(genuine)  # the original is untouched and still usable


def test_mutating_a_genuine_outcome_in_place_revokes_it(guard) -> None:
    candidate = as_candidate(doc("poc_chain_idor"))
    outcome = run(candidate, guard, ReplayLab(patched=True))
    assert outcome.result is ReplayResult.PATCHED and is_issued(outcome)
    object.__setattr__(outcome, "result", ReplayResult.VULNERABLE)  # bypasses frozen=True
    object.__setattr__(outcome, "success", (Verdict.HOLDS,))
    object.__setattr__(outcome, "failure", (Verdict.FAILS, Verdict.FAILS))
    assert not is_issued(outcome)
    with pytest.raises(PromotionError, match="outcome_not_issued"):
        promote(candidate, outcome)


def test_an_outcome_promotes_at_most_once(guard) -> None:
    candidate = as_candidate(doc("poc_chain_idor"))
    outcome = vulnerable(candidate, guard)
    promote(candidate, outcome, now=at_now)
    assert not is_issued(outcome)
    with pytest.raises(PromotionError, match="outcome_not_issued"):
        promote(candidate, outcome, now=at_now)


def test_a_refused_promotion_does_not_use_up_the_outcome(guard) -> None:
    candidate = as_candidate(doc("poc_chain_idor"))
    outcome = run(candidate, guard, ReplayLab(patched=True))
    with pytest.raises(PromotionError, match="not_vulnerable"):
        promote(candidate, outcome)
    assert is_issued(outcome)


def test_the_registry_forgets_outcomes_that_are_gone(guard) -> None:
    candidate = as_candidate(doc("poc_chain_idor"))
    outcome = run(candidate, guard, ReplayLab())
    key = id(outcome)
    assert key in engine._ISSUED
    del outcome
    gc.collect()
    assert key not in engine._ISSUED


def test_retiring_something_never_issued_is_harmless(guard) -> None:
    candidate = as_candidate(doc("poc_chain_idor"))
    size = len(engine._ISSUED)
    engine.retire(_hand_built(candidate))
    assert len(engine._ISSUED) == size
    assert not is_issued(object()) and not is_issued(None)


def test_nothing_outside_promotion_builds_a_verified_poc() -> None:
    """Static check: only promotion.py validates or constructs a PocReplay in red_team."""
    offenders = []
    for source in (RED_ROOT / "src" / "red_team").rglob("*.py"):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            text = ast.unparse(func)
            if text in {
                "PocReplay",
                "PocReplay.model_validate",
                "PocReplay.model_validate_json",
                "PocReplay.model_construct",
                "PocReplay.construct",
            } or (isinstance(func, ast.Attribute) and func.attr == "model_construct"):
                offenders.append(f"{Path(source).relative_to(RED_ROOT)}:{node.lineno} {text}")
    assert offenders == [
        f"{Path('src/red_team/verification/promotion.py')}:"
        f"{_promotion_validate_line()} PocReplay.model_validate"
    ]


def _promotion_validate_line() -> int:
    source = (RED_ROOT / "src/red_team/verification/promotion.py").read_text(encoding="utf-8")
    return next(
        i for i, line in enumerate(source.splitlines(), 1) if "PocReplay.model_validate(" in line
    )


# ---- refusals on genuine outcomes ---------------------------------------------------------


@pytest.mark.parametrize(("patched", "control_ok"), [(True, True), (False, False)])
def test_only_a_vulnerable_outcome_is_promoted(guard, patched, control_ok) -> None:
    candidate = as_candidate(doc("poc_chain_idor"))
    outcome = run(candidate, guard, ReplayLab(patched=patched, control_ok=control_ok))
    with pytest.raises(PromotionError) as err:
        promote(candidate, outcome)
    assert err.value.code == "not_vulnerable"


def test_contradictory_evidence_is_never_promotable(guard) -> None:
    data = doc("poc_chain_idor")
    data["assertions"]["failure"].append(
        {"step_id": "s2", "subject": "status", "op": "eq", "value": 200, "json_path": None}
    )
    candidate = as_candidate(data)
    outcome = run(candidate, guard, ReplayLab())
    assert outcome.reason == "contradictory_evidence"
    with pytest.raises(PromotionError, match="not_vulnerable"):
        promote(candidate, outcome)


def test_an_outcome_from_another_poc_is_refused(guard) -> None:
    idor = as_candidate(doc("poc_chain_idor"))
    other = PocCandidate.model_validate(doc("poc_unverified_candidate"))
    with pytest.raises(PromotionError, match="outcome_mismatch"):
        promote(idor, vulnerable(other, guard))


def test_a_candidate_edited_after_its_replay_is_refused(guard) -> None:
    data = doc("poc_chain_idor")
    candidate = as_candidate(data)
    outcome = vulnerable(candidate, guard)
    data["steps"][1]["url"] = "http://juice-shop.lab:3000/rest/basket/3"
    with pytest.raises(PromotionError, match="outcome_mismatch"):
        promote(as_candidate(data), outcome)


def test_out_of_band_evidence_proved_only_by_responses_is_refused(guard) -> None:
    data = doc("poc_reflected_xss")
    data["assertions"]["success"] = [
        {
            "step_id": "s2",
            "subject": "body_contains",
            "op": "contains",
            "value": "reflected-marker",
            "json_path": None,
        }
    ]
    candidate = as_candidate(data)
    assert candidate.evidence.type in PROBE_EVIDENCE
    outcome = vulnerable(candidate, guard)  # no probe asked: assertions alone
    with pytest.raises(PromotionError, match="evidence_not_observed"):
        promote(candidate, outcome)


def test_a_probe_that_did_not_observe_cannot_promote(guard) -> None:
    candidate = as_candidate(doc("poc_reflected_xss"))
    outcome = run(candidate, guard, ReplayLab(), probe=StubProbe(answer=Observation.NOT_OBSERVED))
    with pytest.raises(PromotionError, match="not_vulnerable"):
        promote(candidate, outcome)


# ---- defence in depth: an engine bug still cannot verify a PoC ----------------------------


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"control_check": CheckResult.FAILED}, "control_check_failed"),
        ({"auth_validated": False}, "control_check_failed"),
        ({"target_reachable": False}, "control_check_failed"),
        ({"success": ()}, "not_vulnerable"),
        ({"success": (Verdict.HOLDS, Verdict.FAILS)}, "not_vulnerable"),
        ({"success": (Verdict.UNKNOWN,)}, "not_vulnerable"),
        ({"failure": (Verdict.HOLDS, Verdict.FAILS)}, "contradictory_evidence"),
        ({"failure": (Verdict.UNKNOWN, Verdict.FAILS)}, "contradictory_evidence"),
        ({"evidence_verifier": Verifier.PLAYWRIGHT}, "verifier_mismatch"),
    ],
)
def test_promotion_rechecks_what_the_engine_guarantees(guard, changes, code) -> None:
    candidate = as_candidate(doc("poc_chain_idor"))
    with pytest.raises(PromotionError) as err:
        promote(candidate, engine_bug(vulnerable(candidate, guard), **changes))
    assert err.value.code == code


@pytest.mark.parametrize("verifier", [None, Verifier.OOB_LISTENER])
def test_out_of_band_evidence_needs_the_matching_observing_probe(guard, verifier) -> None:
    candidate = as_candidate(doc("poc_reflected_xss"))
    outcome = vulnerable(candidate, guard, probe=StubProbe())
    with pytest.raises(PromotionError, match="evidence_not_observed"):
        promote(candidate, engine_bug(outcome, evidence_verifier=verifier))


def test_types_are_enforced(guard) -> None:
    candidate = as_candidate(doc("poc_chain_idor"))
    outcome = vulnerable(candidate, guard)
    with pytest.raises(TypeError, match="PocCandidate"):
        promote(PocReplay.model_validate(doc("poc_chain_idor")), outcome)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="ReplayOutcome"):
        promote(candidate, {"result": "vulnerable"})  # type: ignore[arg-type]
