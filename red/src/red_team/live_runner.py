"""Live lab-attack wiring (separately approved): the M02-M04 engines and the R1 replay
against the Red-only Docker lab, and nothing else.

This is the one place that turns the opt-in on. It builds:

* a :class:`~red_team.scope.PortRestrictedGuard` pinned both to the scope allowlist's hosts
  *and* to the exact ports the recon'd surface uses, so a live run can reach only what recon
  mapped on the lab host -- never another local service (an LLM server, the Docker API);
* a :class:`~red_team.scope.PinnedHTTPTransport` for discovery and for verification, so every
  socket goes to a guard-vetted IP;
* a :class:`~red_team.orchestrator.engine.Session` and ``run_engine`` with ``live=True``.

Every outbound request still passes the scope guard and the pinned connect, so a target
outside the lab -- another host or port, a redirect, or a rebound DNS answer -- is refused
before a socket opens. The R1 gate is unchanged: only a candidate that replays ``vulnerable``
is promoted, and the ``dom_execution`` probe renders the captured response in a locked-down
headless browser, so a reflected-XSS finding reflects real execution, not a guess.

Off by default: nothing imports this unless the operator passes ``--live`` (the CLI) or runs
the lab demo (``red/lab/live_attack.py``).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from urllib.parse import urlsplit

from red_team.models.asm import AttackSurfaceMap
from red_team.models.poc import EvidenceType, PocCandidate
from red_team.orchestrator.engine import Engine, EngineRun, Session, run_engine
from red_team.orchestrator.governor import LoopGovernor
from red_team.orchestrator.hypotheses import HypothesisPlan, ProbeKit, plan_hypotheses
from red_team.orchestrator.memory import MemoryStore, MemoryStoreError
from red_team.reporting.secrets import SecretStore
from red_team.scope import (
    CorrelationContext,
    PinnedHTTPTransport,
    PortRestrictedGuard,
    ScopeConfig,
    SystemResolver,
)
from red_team.verification.browser_probe import BrowserRunner, PlaywrightDomProbe
from red_team.verification.oob_probe import OobCallbackProbe, OobListener
from red_team.verification.replay import ReplayOutcome, replay

log = logging.getLogger(__name__)

_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def _port_of(url: str) -> int:
    parts = urlsplit(url.strip())
    if parts.port is not None:
        return parts.port
    return _DEFAULT_PORTS.get(parts.scheme.lower(), 0)


def asm_ports(asm: AttackSurfaceMap) -> frozenset[int]:
    """The destination ports the recon'd surface actually uses (0 -- an unknown scheme --
    is dropped). Live mode is pinned to exactly these."""
    ports = {_port_of(asm.target)} if asm.target else set()
    ports |= {_port_of(e.url) for e in asm.endpoints}
    ports.discard(0)
    return frozenset(ports)


class LiveOobListener:
    """Reads the Red-only lab's OOB listener over the loopback for the SSRF probe.

    The listener container records inbound tokens and answers ``GET /__hits/<token>`` with
    ``{"seen": bool}``. This asks it whether a given correlation token arrived. It talks to
    the operator's own listener (not an attack target), so it is a plain loopback client; it
    fails closed (``seen`` -> ``False``) on any error, so a listener problem never fabricates
    evidence.
    """

    def __init__(self, base_url: str, *, timeout_s: float = 3.0) -> None:
        self._base = base_url.rstrip("/")
        self._timeout_s = timeout_s

    def seen(self, token: str) -> bool:
        import httpx

        try:
            response = httpx.get(f"{self._base}/__hits/{token}", timeout=self._timeout_s)
            return bool(response.json().get("seen")) if response.status_code == 200 else False
        except Exception:  # noqa: BLE001 - a listener problem is "no proof", never a guess
            log.debug("live oob listener query failed; reporting not-seen")
            return False


def build_live_guard(
    asm: AttackSurfaceMap, scope: ScopeConfig, *, extra_ports: Iterable[int] = ()
) -> PortRestrictedGuard:
    """A scope guard pinned to the allowlist's hosts *and* to the recon'd ports (plus any
    ``extra_ports``, e.g. the OOB listener for SSRF verification)."""
    ports = set(asm_ports(asm)) | set(extra_ports)
    if not ports:
        raise ValueError("the attack surface map has no usable target port")
    return PortRestrictedGuard(scope, SystemResolver(), allowed_ports=ports)


def _seed_probe_endpoints(memory: MemoryStore, plan: HypothesisPlan) -> None:
    """Register every endpoint a hypothesis will probe, so the governor can admit it.

    Some probes target synthetic endpoints recon never discovered -- debug paths such as
    ``/actuator/env``, for instance -- which are legitimate live probe targets (the guard
    still vets them). The governor tracks attempts per known endpoint, so these must be in
    memory first; this adds them (ignoring any already present)."""
    for family in (plan.business_logic, plan.web_session, plan.api_mobile, plan.llm):
        for hypothesis in family:
            endpoint = getattr(hypothesis, "endpoint", None)
            if endpoint is not None:
                try:
                    memory.add_endpoint(endpoint)
                except MemoryStoreError:  # already known, or memory full
                    pass


def build_live_runner(
    asm: AttackSurfaceMap,
    *,
    asset_id: str,
    scope: ScopeConfig,
    secrets: SecretStore,
    exercise_run_id: str,
    kit: ProbeKit | None = None,
    dom_runner: BrowserRunner | None = None,
    oob_listener: OobListener | None = None,
    extra_ports: Iterable[int] = (),
) -> Callable[[Engine], EngineRun]:
    """Build the per-asset ``run_one`` the campaign calls for each engine, live.

    Memory (and so the no-repeat budget) is shared across the asset's engines; each engine
    gets a fresh ``Session`` and pinned transports, as offline -- ``run_engine`` closes the
    session it is given, so one cannot be reused. ``kit`` must be the same :class:`ProbeKit`
    the campaign plans with, so the endpoints seeded here match the ones the engines probe.
    ``dom_runner`` lets a test inject a fake browser; by default the real headless Chromium
    runner backs the ``dom_execution`` probe. ``oob_listener`` (when given) backs the
    ``oob_callback`` probe, so a blind-SSRF candidate is verified by a real callback to the
    lab's own listener. The returned callable opens real sockets to the lab -- through the
    guard and the pinned transport -- so it is the live path, exercised by the lab run
    rather than the unit suite.
    """
    kit = kit or ProbeKit()
    guard = build_live_guard(asm, scope, extra_ports=extra_ports)
    correlation = CorrelationContext(exercise_run_id)
    memory = MemoryStore(exercise_run_id, secrets)
    memory.add_surface(asm)
    _seed_probe_endpoints(memory, plan_hypotheses(asm, asset_id, kit))
    probes = {EvidenceType.DOM_EXECUTION: PlaywrightDomProbe(guard, runner=dom_runner)}
    if oob_listener is not None:
        probes[EvidenceType.OOB_CALLBACK] = OobCallbackProbe(oob_listener)

    def run_one(engine: Engine) -> EngineRun:  # pragma: no cover - opens real lab sockets
        session = Session(
            guard=guard,
            correlation=correlation,
            memory=memory,  # shared: the no-repeat budget spans the asset's engines
            governor=LoopGovernor(memory),
            secrets=secrets,
            transport=PinnedHTTPTransport(guard),
            live=True,
        )
        return run_engine(
            engine,
            session,
            verify_transport=PinnedHTTPTransport(guard),
            probes=probes,
            live=True,
        )

    return run_one


def build_chain_verifier(
    asm: AttackSurfaceMap,
    *,
    scope: ScopeConfig,
    secrets: SecretStore,
    exercise_run_id: str,
    extra_ports: Iterable[int] = (),
) -> Callable[[PocCandidate], ReplayOutcome]:
    """The chain stage's R1 verifier, live: replay one composed chain candidate against the
    lab through the *same* scope guard and pinned transport the per-engine ``run_one`` uses.

    This is not a second execution path: it is :func:`~red_team.verification.replay.replay`
    -- the one R1 gate -- behind the same :func:`build_live_guard` and
    :class:`~red_team.scope.PinnedHTTPTransport`, so a chain step cannot reach anything recon
    did not map, and only a candidate that replays ``vulnerable`` can be promoted. The
    ``dom_execution``/``oob_callback`` probes are not wired here: a chain's terminal evidence
    is a response-level verifier (cross-account, state change), which ``replay`` checks on its
    own. The returned callable opens real sockets to the lab, so it is exercised by the lab
    run rather than the unit suite.
    """
    guard = build_live_guard(asm, scope, extra_ports=extra_ports)

    def verify_chain(candidate: PocCandidate) -> ReplayOutcome:  # pragma: no cover - lab sockets
        return replay(
            candidate,
            guard=guard,
            transport=PinnedHTTPTransport(guard),
            secrets=secrets,
            exercise_run_id=exercise_run_id,
            live=True,
        )

    return verify_chain


__all__ = [
    "LiveOobListener",
    "asm_ports",
    "build_chain_verifier",
    "build_live_guard",
    "build_live_runner",
]
