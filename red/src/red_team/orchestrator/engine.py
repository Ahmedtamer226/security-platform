"""Shared attack-engine harness for the M02 engines.

Each M02 engine (web/session, business-logic, API, LLM) contains only its detection
logic. Everything cross-cutting lives here, so an engine cannot skip a safeguard:

* a :class:`Session` bundles the run's :class:`~red_team.orchestrator.memory.MemoryStore`,
  its :class:`~red_team.orchestrator.governor.LoopGovernor`, and a governed,
  scope-guarded HTTP client. ``session.send`` admits a probe through the governor
  (budget + duplicate check), sends it, records the attempt in memory, and hands back a
  :class:`ProbeResult` already classified by the M03-02 context inspector when a marker
  was given. The governor's hooks count and pace every request; the scope guard refuses
  anything off the allowlist;
* :func:`run_engine` drives an :class:`Engine` and is the **only** way a finding leaves
  discovery. Every :class:`PocCandidate` an engine proposes is re-verified
  deterministically through the R1 gate (:func:`~red_team.verification.replay` then
  :func:`~red_team.verification.promote`); only a candidate that replays ``vulnerable``
  becomes a verified :class:`~red_team.models.poc.PocReplay`. An unverifiable hypothesis
  is recorded as rejected and never exported - this is M04-03 (the anti-hallucination
  gate) made structural.

Offline by default, like R1: both the discovery client and the verification transport are
an ``httpx.MockTransport``. ``Session(..., live=True)`` and ``run_engine(..., live=True)``
additionally accept the scope-guarded lab transport (:class:`PinnedHTTPTransport`) -- the
separately approved lab-attack path, now enabled. The opt-in only authorises the transport
type; the scope guard still vets every request and pins every connect, and the R1 gate is
unchanged, so a live run can reach only allowlisted lab hosts and still promotes only what
replays ``vulnerable``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

import httpx

from red_team.models.asm import Endpoint
from red_team.models.poc import EvidenceType, PocCandidate, PocReplay, ReplayResult
from red_team.orchestrator.context_inspector import Reflection, inspect_reflections
from red_team.orchestrator.governor import LoopGovernor, SkipAttemptError, StopRunError
from red_team.orchestrator.memory import AttemptOutcome, MemoryStore
from red_team.reporting.secrets import SecretStore
from red_team.scope import (
    CorrelationContext,
    ScopeGuard,
    build_scoped_client,
    require_replay_transport,
)
from red_team.verification import MAX_RESPONSE_BYTES, promote, replay
from red_team.verification.probes import EvidenceProbe


@dataclass(frozen=True, slots=True)
class ProbeSpec:
    """One request an engine wants to send during discovery.

    ``payload`` is the semantic attempt the governor fingerprints and de-duplicates
    (not necessarily the wire form). ``method`` and ``url`` default to the endpoint's.
    Set ``marker`` to the canary embedded in the request to get reflections classified.
    """

    endpoint: Endpoint
    technique: str
    payload: Any
    method: str | None = None
    url: str | None = None
    params: Mapping[str, str] | None = None
    json: Any = None
    content: str | bytes | None = None
    headers: Mapping[str, str] | None = None
    marker: str | None = None
    timeout_s: float | None = None  # None keeps the client default


@dataclass(slots=True)
class ProbeResult:
    """What came back for a :class:`ProbeSpec`. A skipped probe sent nothing."""

    spec: ProbeSpec
    skipped: bool = False
    skip_reason: str | None = None
    status: int | None = None
    elapsed_ms: float | None = None
    body: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)
    reflections: tuple[Reflection, ...] = ()
    _ticket: Any = field(default=None, repr=False)
    _recorded: bool = field(default=False, repr=False)


@dataclass(frozen=True, slots=True)
class RejectedCandidate:
    """A proposed PoC that failed the R1 gate, so it is never a finding."""

    poc_id: str
    result: ReplayResult
    reason: str | None


@dataclass(frozen=True, slots=True)
class EngineRun:
    """The outcome of driving one engine: only verified findings, plus what was rejected."""

    engine: str
    verified: tuple[PocReplay, ...]
    rejected: tuple[RejectedCandidate, ...]
    stopped: str | None  # the governor stop code, if the run was cut short
    steps: int
    requests: int
    attempts: int


@runtime_checkable
class Engine(Protocol):
    """An M02 engine: detection logic that probes a session and proposes candidates."""

    name: str

    def discover(self, session: Session) -> Iterator[PocCandidate]:
        """Probe ``session`` and yield each :class:`PocCandidate` it believes is real."""
        ...


class Session:
    """The services one engine shares for one run. Use as a context manager."""

    def __init__(
        self,
        *,
        guard: ScopeGuard,
        correlation: CorrelationContext,
        memory: MemoryStore,
        governor: LoopGovernor,
        secrets: SecretStore,
        transport: httpx.MockTransport,
        clock: Callable[[], float] | None = None,
        live: bool = False,
    ) -> None:
        # offline by default; live=True also allows the scope-guarded lab transport (no bypass)
        require_replay_transport(transport, live=live)
        self.guard = guard
        self.correlation = correlation
        self.memory = memory
        self.governor = governor
        self.secrets = secrets
        self._clock = clock if clock is not None else governor._clock
        self._client = build_scoped_client(
            guard, inner=transport, correlation=correlation, event_hooks=self._hooks()
        )
        self._open: list[ProbeResult] = []

    def _hooks(self) -> dict[str, list[Callable[..., None]]]:
        return {
            "request": [self.governor.before_request],
            "response": [self.governor.after_response],
        }

    @property
    def exercise_run_id(self) -> str:
        return self.memory.exercise_run_id

    def __enter__(self) -> Session:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        """Finish any probe the engine left unrecorded (as an error) and shut the client."""
        for result in self._open:
            if not result._recorded:
                self._finish(result, AttemptOutcome.ERROR)
        self._open.clear()
        self._client.close()

    def begin_step(self) -> int:
        """Start one reasoning step (the governor's step budget)."""
        return self.governor.begin_step()

    def send(self, spec: ProbeSpec) -> ProbeResult:
        """Admit, send and record one probe. A duplicate or over-budget probe is skipped.

        Raises :class:`StopRunError` when a budget is exhausted: the run must end.
        """
        if not isinstance(spec, ProbeSpec):
            raise TypeError("send needs a ProbeSpec")
        try:
            ticket = self.governor.admit(spec.endpoint, spec.payload, technique=spec.technique)
        except SkipAttemptError as skip:
            return ProbeResult(spec, skipped=True, skip_reason=skip.code)
        # a StopRunError from admit propagates: the run is over.
        start = self._clock()
        try:
            response = self._client.request(
                spec.method or spec.endpoint.method.value,
                spec.url or spec.endpoint.url,
                params=dict(spec.params) if spec.params else None,
                json=spec.json,
                content=spec.content,
                headers=dict(spec.headers) if spec.headers else None,
                timeout=httpx.USE_CLIENT_DEFAULT if spec.timeout_s is None else spec.timeout_s,
            )
        except BaseException:
            # the request was counted but never completed; keep memory consistent
            self.governor.finish(ticket, AttemptOutcome.ERROR)
            raise
        body = response.content[:MAX_RESPONSE_BYTES].decode("utf-8", "replace")
        reflections = inspect_reflections(body, spec.marker) if spec.marker else ()
        result = ProbeResult(
            spec,
            status=response.status_code,
            elapsed_ms=(self._clock() - start) * 1000.0,
            body=body,
            headers=dict(response.headers),
            reflections=reflections,
            _ticket=ticket,
        )
        self._open.append(result)
        return result

    def record(self, result: ProbeResult, outcome: AttemptOutcome) -> None:
        """Set the memory outcome for a sent probe. Each probe is recorded once."""
        if not isinstance(result, ProbeResult):
            raise TypeError("record needs a ProbeResult")
        if result.skipped or result._recorded:
            return
        self._finish(result, AttemptOutcome(outcome))

    def _finish(self, result: ProbeResult, outcome: AttemptOutcome) -> None:
        self.governor.finish(result._ticket, outcome)
        result._recorded = True


def run_engine(
    engine: Engine,
    session: Session,
    *,
    verify_transport: httpx.MockTransport,
    probe: EvidenceProbe | None = None,
    probes: Mapping[EvidenceType, EvidenceProbe] | None = None,
    live: bool = False,
) -> EngineRun:
    """Drive ``engine`` and verify every candidate it proposes through the R1 gate.

    ``verify_transport`` backs the deterministic replay: an ``httpx.MockTransport`` by
    default, or -- with ``live=True`` -- the scope-guarded lab transport (the separately
    approved lab-attack path). The gate is unchanged either way: only a candidate that
    replays ``vulnerable`` is promoted, so a live run cannot manufacture a finding.
    Returns only verified findings, plus the candidates the gate rejected.

    A probe answers ``evidence_observed`` only for the one evidence type its verifier names,
    so a run that mixes evidence kinds (the web engine's DOM/OOB/timing candidates) passes
    ``probes``, a mapping from evidence type to the probe that verifies it; each candidate is
    gated with the probe its own ``evidence.type`` selects. ``probe`` is the single-probe
    shortcut for a run of one evidence kind. Give one or the other, not both.
    """
    if not isinstance(engine, Engine):
        raise TypeError("run_engine needs an Engine (name + discover)")
    require_replay_transport(verify_transport, live=live)
    if probe is not None and probes is not None:
        raise ValueError("pass either probe or probes, not both")
    verified: list[PocReplay] = []
    rejected: list[RejectedCandidate] = []
    stopped: str | None = None
    with session:
        candidates = engine.discover(session)
        try:
            for candidate in candidates:
                chosen = probes.get(candidate.evidence.type) if probes is not None else probe
                finding = _gate(session, candidate, verify_transport, chosen, rejected, live=live)
                if finding is not None:
                    verified.append(finding)
        except StopRunError as stop:
            stopped = stop.code
            candidates.close()
    return EngineRun(
        engine.name,
        tuple(verified),
        tuple(rejected),
        stopped,
        session.governor.steps,
        session.governor.requests,
        len(session.memory.attempts()),
    )


def _gate(
    session: Session,
    candidate: PocCandidate,
    verify_transport: httpx.MockTransport,
    probe: EvidenceProbe | None,
    rejected: list[RejectedCandidate],
    *,
    live: bool = False,
) -> PocReplay | None:
    if not isinstance(candidate, PocCandidate):
        raise TypeError("an engine may only propose a PocCandidate")
    outcome = replay(
        candidate,
        guard=session.guard,
        transport=verify_transport,
        probe=probe,
        secrets=session.secrets,
        exercise_run_id=session.exercise_run_id,
        live=live,
    )
    if outcome.result is ReplayResult.VULNERABLE:
        return promote(candidate, outcome)
    rejected.append(RejectedCandidate(str(candidate.poc_id), outcome.result, outcome.reason))
    return None


__all__ = [
    "Engine",
    "EngineRun",
    "ProbeResult",
    "ProbeSpec",
    "RejectedCandidate",
    "Session",
    "run_engine",
]
