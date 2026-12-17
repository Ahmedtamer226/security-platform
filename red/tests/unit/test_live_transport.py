"""The opt-in live lab transport for the R1 engines and replay (separately approved).

Two guarantees are proven here:

1. **Off by default.** Nothing accepts the scope-guarded lab transport unless the caller
   passes ``live=True``; the default stays ``httpx.MockTransport`` only. There is no third
   kind of transport, so there is no path to a raw, unguarded socket.
2. **Lab-only, before any socket.** On the live path every request still goes through the
   scope guard and the pinned connect, so a target the guard did not vet -- directly, by a
   redirect, or by a DNS answer that moves off the lab (rebinding) -- is refused before a
   socket opens. No real sockets or DNS: scripted resolvers and a recording backend stand
   in, and conftest's kill-switch stays active.

The anti-hallucination gate is unchanged by the flag -- ``live`` only selects the transport
type -- so these tests confirm the gate still runs on the live path. Whether it holds end to
end against the running lab (vulnerable -> Finding, safe control -> no Finding) is to be
checked by the live lab run under red/lab, not here.
"""

from __future__ import annotations

import httpx
import pytest

from red_team.models.poc import ReplayResult
from red_team.orchestrator.engine import Session, run_engine
from red_team.orchestrator.governor import LoopGovernor
from red_team.orchestrator.memory import MemoryStore
from red_team.reporting.secrets import SecretStore
from red_team.scope import PinnedHTTPTransport, require_replay_transport
from red_team.verification import replay
from tests.conftest import FIXTURE_EXERCISE_RUN_ID
from tests.unit.test_replay_engine import verified
from tests.unit.test_scope_pinning import (
    LAB_IP,
    PUBLIC_IP,
    RecordingBackend,
    ctx,
    http_response,
    scripted_guard,
)

MOCK = httpx.MockTransport(lambda _r: httpx.Response(200))


def _live_transport(guard, responses=20, fail_on=None):
    backend = RecordingBackend([http_response() for _ in range(responses)], fail_on=fail_on)
    return PinnedHTTPTransport(guard, network_backend=backend), backend


def _session(guard, transport, *, live):
    secrets = SecretStore()
    memory = MemoryStore(FIXTURE_EXERCISE_RUN_ID, secrets)
    governor = LoopGovernor(memory)
    return Session(
        guard=guard,
        correlation=ctx(),
        memory=memory,
        governor=governor,
        secrets=secrets,
        transport=transport,
        live=live,
    )


class _EmptyEngine:
    name = "none"

    def discover(self, session):
        return iter(())


# ---- off by default: the live transport type is gated behind live=True -------------------


def test_require_replay_transport_is_offline_by_default(guard) -> None:
    pinned, _ = _live_transport(guard)
    require_replay_transport(MOCK, live=False)  # the default: a MockTransport is fine
    require_replay_transport(MOCK, live=True)  # a MockTransport is still fine when live
    require_replay_transport(pinned, live=True)  # the lab transport, explicitly opted in
    with pytest.raises(ValueError, match="offline only"):
        require_replay_transport(pinned, live=False)  # refused without the opt-in
    with pytest.raises(ValueError, match="live transport must be"):
        require_replay_transport(object(), live=True)  # nothing else is ever accepted


def test_replay_refuses_the_lab_transport_unless_opted_in(guard) -> None:
    pinned, backend = _live_transport(guard)
    with pytest.raises(ValueError, match="offline only"):
        replay(verified("poc_chain_idor"), guard=guard, transport=pinned)  # live defaults to False
    assert backend.connected == []  # refused before anything is sent


def test_run_engine_refuses_the_lab_transport_unless_opted_in(guard) -> None:
    pinned, _ = _live_transport(guard)
    session = _session(guard, MOCK, live=False)
    with pytest.raises(ValueError, match="offline only"):
        run_engine(_EmptyEngine(), session, verify_transport=pinned)  # live defaults to False


def test_session_refuses_the_lab_transport_unless_opted_in(guard) -> None:
    pinned, _ = _live_transport(guard)
    with pytest.raises(ValueError, match="offline only"):
        _session(guard, pinned, live=False)
    _session(guard, pinned, live=True).close()  # the opt-in is accepted


# ---- lab-only, enforced before any socket opens ------------------------------------------


def test_a_live_replay_connects_only_to_the_vetted_lab_ip(guard) -> None:
    pinned, backend = _live_transport(guard)
    replay(verified("poc_chain_idor"), guard=guard, transport=pinned, live=True)
    assert backend.connected, "the live replay reached the lab"
    # every socket went to the IP the guard vetted, never a hostname or an off-lab address
    assert all(host == LAB_IP for host, _ in backend.connected)


def test_a_live_replay_to_a_rebound_host_is_refused_before_any_socket() -> None:
    # the lab name now resolves off the lab (DNS rebinding); the guard must refuse it
    guard = scripted_guard({"juice-shop.lab": [[PUBLIC_IP]]})
    pinned, backend = _live_transport(guard)
    outcome = replay(verified("poc_chain_idor"), guard=guard, transport=pinned, live=True)
    assert outcome.result is ReplayResult.INCONCLUSIVE
    assert str(outcome.reason).startswith("scope_refused")
    assert backend.connected == []  # no socket was ever opened


def test_a_live_replay_does_not_follow_a_redirect_off_the_lab(guard) -> None:
    # the lab returns a 302 pointing off-lab; with follow_redirects=False it is never chased
    backend = RecordingBackend(
        [http_response(302, extra="Location: http://evil.example/\r\n") for _ in range(20)]
    )
    pinned = PinnedHTTPTransport(guard, network_backend=backend)
    replay(verified("poc_chain_idor"), guard=guard, transport=pinned, live=True)
    assert backend.connected  # the lab was reached
    assert all(host == LAB_IP for host, _ in backend.connected)  # but nothing off the lab
