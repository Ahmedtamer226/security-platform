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
from red_team.scope import (
    OutOfScopeError,
    PinnedHTTPTransport,
    PortRestrictedGuard,
    ScopeReason,
    StaticResolver,
    build_scoped_client,
    load_scope_config,
    require_replay_transport,
)
from red_team.verification import replay
from tests.conftest import FIXTURE_EXERCISE_RUN_ID, SCOPE_CONFIG_PATH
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


# ---- live mode pins the destination port to the lab, not the whole machine ---------------
#
# scope.yaml admits localhost / 127.0.0.1 with no port limit, so without this the live path
# could reach any service on the operator's box. The live guard pins the port to the lab's.

LAB_PORTS = (8099, 18080)  # vulnapp and the OOB listener (red/lab/docker-compose.yml)
OTHER_LOCAL_PORT = 11435  # e.g. a local LLM server: on the box, but not the lab


def _port_guard(allowed_ports: tuple[int, ...] = LAB_PORTS) -> PortRestrictedGuard:
    return PortRestrictedGuard(
        load_scope_config(SCOPE_CONFIG_PATH),
        StaticResolver({"localhost": ["127.0.0.1"]}),
        allowed_ports=allowed_ports,
    )


def test_live_port_guard_allows_the_lab_port_but_not_another_local_port() -> None:
    guard = _port_guard()
    assert guard.check(f"http://localhost:{LAB_PORTS[0]}/").allowed  # the lab is fine
    denied = guard.check(f"http://localhost:{OTHER_LOCAL_PORT}/")  # same host, other port
    assert not denied.allowed
    assert denied.reason is ScopeReason.PORT_NOT_ALLOWED


def test_a_live_request_to_another_local_port_is_refused_before_any_socket() -> None:
    guard = _port_guard()
    backend = RecordingBackend([http_response()])
    inner = PinnedHTTPTransport(guard, network_backend=backend)
    with build_scoped_client(guard, inner, correlation=ctx()) as client:
        with pytest.raises(OutOfScopeError) as exc:
            client.get(f"http://localhost:{OTHER_LOCAL_PORT}/")
    assert exc.value.decision.reason is ScopeReason.PORT_NOT_ALLOWED
    assert backend.connected == []  # no socket opened to the off-lab port


def test_a_live_request_to_the_lab_port_still_connects() -> None:
    guard = _port_guard()
    backend = RecordingBackend([http_response(body=b"lab")])
    inner = PinnedHTTPTransport(guard, network_backend=backend)
    with build_scoped_client(guard, inner, correlation=ctx()) as client:
        assert client.get(f"http://localhost:{LAB_PORTS[0]}/").text == "lab"
    assert backend.connected == [("127.0.0.1", LAB_PORTS[0])]  # the vetted lab target only


def test_live_port_guard_denies_a_url_with_no_explicit_port() -> None:
    # http://localhost/ means port 80 (scheme default), which is not the lab's
    denied = _port_guard().check("http://localhost/")
    assert not denied.allowed
    assert denied.reason is ScopeReason.PORT_NOT_ALLOWED


def test_live_port_guard_needs_at_least_one_port() -> None:
    with pytest.raises(ValueError, match="at least one allowed port"):
        _port_guard(allowed_ports=())


def test_live_port_guard_defers_to_the_base_allowlist_first() -> None:
    guard = _port_guard()
    assert guard.allowed_ports == frozenset(LAB_PORTS)
    # an off-lab host is denied by the base guard; the port allowlist never overrides that
    denied = guard.check(f"http://evil.example:{LAB_PORTS[0]}/")
    assert not denied.allowed
    assert denied.reason is ScopeReason.HOST_NOT_ALLOWLISTED
