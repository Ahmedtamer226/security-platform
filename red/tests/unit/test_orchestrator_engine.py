"""Shared attack-engine harness: the Session services and the R1 verification gate.

Offline only. Discovery runs against a small reflecting MockTransport; the verification
gate replays the real shared PoC fixtures against R1's ReplayLab.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from red_team.models.asm import AttackSurfaceMap, Endpoint
from red_team.models.poc import PocCandidate, PocReplay, ReplayResult
from red_team.orchestrator.context_inspector import SinkContext
from red_team.orchestrator.engine import (
    Engine,
    EngineRun,
    ProbeResult,
    ProbeSpec,
    RejectedCandidate,
    Session,
    run_engine,
)
from red_team.orchestrator.governor import GovernorLimits, LoopGovernor, StopRunError
from red_team.orchestrator.memory import AttemptOutcome, MemoryStore
from red_team.reporting.secrets import SecretStore
from red_team.scope import OutOfScopeError
from tests.conftest import FIXTURE_DIR, FIXTURE_EXERCISE_RUN_ID, load_json
from tests.unit.test_replay_engine import ReplayLab, StubProbe, as_candidate, doc

LAB = "http://juice-shop.lab:3000"
MARK = "CANARY7x"


class ReflectLab:
    """A discovery target: echoes the ``q`` parameter into an HTML attribute."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        q = request.url.params.get("q", "")
        return httpx.Response(200, text=f'<input value="{q}">', headers={"x-note": "lab"})


@pytest.fixture
def asm() -> AttackSurfaceMap:
    return AttackSurfaceMap.model_validate(load_json(FIXTURE_DIR / "asm_sample.json"))


@pytest.fixture
def memory(asm: AttackSurfaceMap) -> MemoryStore:
    store = MemoryStore(FIXTURE_EXERCISE_RUN_ID, SecretStore())
    store.add_surface(asm)
    return store


def build_session(memory: MemoryStore, guard, correlation, lab: ReflectLab, **limits) -> Session:
    governor = LoopGovernor(memory, GovernorLimits(**limits) if limits else None)
    return Session(
        guard=guard,
        correlation=correlation,
        memory=memory,
        governor=governor,
        secrets=memory._store,
        transport=lab.transport,
    )


def ep(memory: MemoryStore, endpoint_id: str = "ep-002") -> Endpoint:
    return memory.endpoint(endpoint_id)


class ScriptedEngine:
    """A fake engine that sends given probes, then proposes given candidates."""

    def __init__(
        self,
        name: str = "scripted",
        *,
        probes: tuple[ProbeSpec, ...] = (),
        candidates: tuple[PocCandidate, ...] = (),
        steps: int = 0,
        outcome: AttemptOutcome = AttemptOutcome.FAILED,
        record: bool = True,
    ) -> None:
        self.name = name
        self._probes = probes
        self._candidates = candidates
        self._steps = steps
        self._outcome = outcome
        self._record = record
        self.results: list[ProbeResult] = []

    def discover(self, session: Session) -> Iterator[PocCandidate]:
        for _ in range(self._steps):
            session.begin_step()
        for spec in self._probes:
            result = session.send(spec)
            self.results.append(result)
            if self._record and not result.skipped:
                session.record(result, self._outcome)
        yield from self._candidates


# ---- Session construction -----------------------------------------------------------------


def test_the_session_is_offline_only(memory, guard, correlation) -> None:
    governor = LoopGovernor(memory)
    with pytest.raises(ValueError, match="MockTransport"):
        Session(
            guard=guard,
            correlation=correlation,
            memory=memory,
            governor=governor,
            secrets=memory._store,
            transport=httpx.HTTPTransport(),
        )  # type: ignore[arg-type]


# ---- sending probes -----------------------------------------------------------------------


def test_a_probe_is_sent_recorded_and_its_reflection_classified(memory, guard, correlation) -> None:
    lab = ReflectLab()
    with build_session(memory, guard, correlation, lab) as session:
        spec = ProbeSpec(
            ep(memory),
            technique="xss.reflected",
            payload={"q": MARK},
            params={"q": MARK},
            marker=MARK,
        )
        result = session.send(spec)
        session.record(result, AttemptOutcome.CANDIDATE)
        assert result.status == 200 and not result.skipped
        assert result.headers["x-note"] == "lab"
        assert [r.context for r in result.reflections] == [SinkContext.ATTR_DOUBLE]
    assert len(lab.requests) == 1
    assert memory.failed_attempts() == () and len(memory.attempts()) == 1
    assert memory.attempts()[0].outcome is AttemptOutcome.CANDIDATE


def test_every_sent_request_carries_the_correlation_headers(memory, guard, correlation) -> None:
    lab = ReflectLab()
    with build_session(memory, guard, correlation, lab) as session:
        session.record(session.send(ProbeSpec(ep(memory), technique="t", payload="x")), "failed")
    sent = lab.requests[0]
    assert sent.headers["x-exercise-run-id"] == FIXTURE_EXERCISE_RUN_ID


def test_a_duplicate_probe_is_skipped_and_never_sent(memory, guard, correlation) -> None:
    lab = ReflectLab()
    with build_session(memory, guard, correlation, lab) as session:
        spec = ProbeSpec(ep(memory), technique="t", payload={"q": "same"}, params={"q": "same"})
        first = session.send(spec)
        session.record(first, AttemptOutcome.FAILED)
        again = session.send(spec)  # identical payload
        assert first.skipped is False and again.skipped is True
        assert again.skip_reason == "duplicate_payload" and again.status is None
    assert len(lab.requests) == 1


def test_send_type_checks_its_argument(memory, guard, correlation) -> None:
    with build_session(memory, guard, correlation, ReflectLab()) as session:
        with pytest.raises(TypeError, match="ProbeSpec"):
            session.send({"endpoint": "ep-002"})  # type: ignore[arg-type]


def test_record_type_checks_its_argument(memory, guard, correlation) -> None:
    with build_session(memory, guard, correlation, ReflectLab()) as session:
        with pytest.raises(TypeError, match="ProbeResult"):
            session.record("not a result", AttemptOutcome.FAILED)  # type: ignore[arg-type]


def test_record_is_idempotent_and_ignores_skipped_probes(memory, guard, correlation) -> None:
    with build_session(memory, guard, correlation, ReflectLab()) as session:
        result = session.send(ProbeSpec(ep(memory), technique="t", payload="x"))
        session.record(result, AttemptOutcome.FAILED)
        session.record(result, AttemptOutcome.CANDIDATE)  # second call is a no-op
        skipped = ProbeResult(result.spec, skipped=True, skip_reason="duplicate_payload")
        session.record(skipped, AttemptOutcome.FAILED)  # nothing to record
    assert [a.outcome for a in memory.attempts()] == [AttemptOutcome.FAILED]


def test_an_unrecorded_probe_is_finalised_as_error_on_close(memory, guard, correlation) -> None:
    session = build_session(memory, guard, correlation, ReflectLab())
    result = session.send(ProbeSpec(ep(memory), technique="t", payload="x"))
    assert memory.attempts() == ()  # not yet recorded
    session.close()
    assert [a.outcome for a in memory.attempts()] == [AttemptOutcome.ERROR]
    assert result._recorded is True


def test_the_scope_guard_still_refuses_an_out_of_scope_probe(memory, guard, correlation) -> None:
    lab = ReflectLab()
    with build_session(memory, guard, correlation, lab) as session:
        spec = ProbeSpec(ep(memory), technique="t", payload="x", url="http://public.example/")
        with pytest.raises(OutOfScopeError):
            session.send(spec)
    assert lab.requests == []  # transport never reached
    # the attempt was finalised as an error so memory stays consistent
    assert [a.outcome for a in memory.attempts()] == [AttemptOutcome.ERROR]


# ---- budgets during discovery -------------------------------------------------------------


def test_the_request_budget_stops_discovery(memory, guard, correlation) -> None:
    lab = ReflectLab()
    probes = tuple(
        ProbeSpec(ep(memory), technique="t", payload=f"p{i}", params={"q": f"p{i}"})
        for i in range(5)
    )
    engine = ScriptedEngine(probes=probes)
    with build_session(memory, guard, correlation, lab, max_requests=2, burst=10) as session:
        with pytest.raises(StopRunError, match="request_budget"):
            list(engine.discover(session))
    assert len(lab.requests) == 2


def test_the_step_budget_stops_discovery(memory, guard, correlation) -> None:
    engine = ScriptedEngine(steps=10)
    with build_session(memory, guard, correlation, ReflectLab(), max_steps=3) as session:
        with pytest.raises(StopRunError, match="step_budget"):
            list(engine.discover(session))


# ---- the verification gate (run_engine) ---------------------------------------------------


def test_run_engine_type_checks(memory, guard, correlation) -> None:
    session = build_session(memory, guard, correlation, ReflectLab())
    with pytest.raises(TypeError, match="Engine"):
        run_engine(object(), session, verify_transport=ReplayLab().transport)
    session2 = build_session(memory, guard, correlation, ReflectLab())
    with pytest.raises(ValueError, match="MockTransport"):
        run_engine(ScriptedEngine(), session2, verify_transport=httpx.HTTPTransport())  # type: ignore[arg-type]


def test_scripted_engine_satisfies_the_engine_protocol() -> None:
    assert isinstance(ScriptedEngine(), Engine)


def test_a_vulnerable_candidate_is_verified_and_promoted(memory, guard, correlation) -> None:
    candidate = as_candidate(doc("poc_chain_idor"))
    engine = ScriptedEngine("business-logic", candidates=(candidate,))
    run = run_engine(
        engine,
        build_session(memory, guard, correlation, ReflectLab()),
        verify_transport=ReplayLab().transport,
    )
    assert isinstance(run, EngineRun) and run.engine == "business-logic"
    assert run.rejected == () and run.stopped is None
    assert len(run.verified) == 1
    finding = run.verified[0]
    assert isinstance(finding, PocReplay) and finding.replay.result is ReplayResult.VULNERABLE
    assert finding.is_exportable


def test_an_unverifiable_candidate_is_rejected_not_exported(memory, guard, correlation) -> None:
    """M04-03: a hypothesis that does not replay vulnerable never becomes a finding."""
    candidate = as_candidate(doc("poc_chain_idor"))
    engine = ScriptedEngine(candidates=(candidate,))
    run = run_engine(
        engine,
        build_session(memory, guard, correlation, ReflectLab()),
        verify_transport=ReplayLab(patched=True).transport,  # the lab is fixed
    )
    assert run.verified == ()
    assert len(run.rejected) == 1
    rej = run.rejected[0]
    assert isinstance(rej, RejectedCandidate) and rej.result is ReplayResult.PATCHED
    assert rej.poc_id == str(candidate.poc_id)


def test_the_xss_candidate_needs_an_observing_probe_to_verify(memory, guard, correlation) -> None:
    candidate = as_candidate(doc("poc_reflected_xss"))
    engine = ScriptedEngine(candidates=(candidate,))
    # without the browser probe the DOM-execution evidence is unavailable -> rejected
    run = run_engine(
        engine,
        build_session(memory, guard, correlation, ReflectLab()),
        verify_transport=ReplayLab().transport,
    )
    assert run.verified == () and run.rejected[0].result is ReplayResult.INCONCLUSIVE
    # with an observing probe the same candidate verifies
    run2 = run_engine(
        engine,
        build_session(memory, guard, correlation, ReflectLab()),
        verify_transport=ReplayLab().transport,
        probe=StubProbe(),
    )
    assert len(run2.verified) == 1


def test_only_a_poc_candidate_may_be_proposed(memory, guard, correlation) -> None:
    class BadEngine:
        name = "bad"

        def discover(self, session: Session) -> Iterator[Any]:
            yield PocReplay.model_validate(
                doc("poc_chain_idor")
            )  # already-verified, not a candidate

    with pytest.raises(TypeError, match="PocCandidate"):
        run_engine(
            BadEngine(),
            build_session(memory, guard, correlation, ReflectLab()),
            verify_transport=ReplayLab().transport,
        )


def test_a_run_mixes_verified_and_rejected_and_reports_counts(memory, guard, correlation) -> None:
    good = as_candidate(doc("poc_chain_idor"))

    class TwoFindingEngine:
        name = "mixed"

        def discover(self, session: Session) -> Iterator[PocCandidate]:
            session.begin_step()
            session.record(
                session.send(ProbeSpec(ep(memory), technique="idor", payload="probe")),
                AttemptOutcome.CANDIDATE,
            )
            yield good  # verifies against the vulnerable lab
            yield good  # same candidate again -> second replay also vulnerable

    run = run_engine(
        TwoFindingEngine(),
        build_session(memory, guard, correlation, ReflectLab()),
        verify_transport=ReplayLab().transport,
    )
    assert len(run.verified) == 2 and run.rejected == ()
    assert run.steps == 1 and run.requests == 1 and run.attempts == 1


def test_a_budget_stop_ends_the_run_and_is_reported(memory, guard, correlation) -> None:
    good = as_candidate(doc("poc_chain_idor"))

    class RunawayEngine:
        name = "runaway"

        def discover(self, session: Session) -> Iterator[PocCandidate]:
            for i in range(10):
                session.record(
                    session.send(
                        ProbeSpec(ep(memory), technique="t", payload=f"p{i}", params={"q": f"p{i}"})
                    ),
                    AttemptOutcome.FAILED,
                )
            yield good  # never reached: the budget stops the run first

    run = run_engine(
        RunawayEngine(),
        build_session(memory, guard, correlation, ReflectLab(), max_requests=3, burst=10),
        verify_transport=ReplayLab().transport,
    )
    assert run.stopped == "request_budget"
    assert run.verified == () and run.requests == 3


def test_the_client_is_closed_after_the_run(memory, guard, correlation) -> None:
    session = build_session(memory, guard, correlation, ReflectLab())
    run_engine(ScriptedEngine(), session, verify_transport=ReplayLab().transport)
    assert session._client.is_closed
