"""API-02 exercise correlation headers (SRS M01-03, P0; team plan p.2, p.16).

Every scoped request, redirect hops included, carries X-Exercise-Run-ID and
X-Attack-Stage from a required CorrelationContext. Caller-supplied values are
overwritten. Missing or invalid metadata is refused before any socket opens.
No network: MockTransport / httpcore mock streams only.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Iterator
from typing import Any

import httpcore
import httpx
import pytest

from red_team.scope import (
    ATTACK_STAGE_HEADER,
    EXERCISE_RUN_ID_HEADER,
    AsyncScopeGuardedTransport,
    AttackStage,
    CorrelationContext,
    CorrelationError,
    OutOfScopeError,
    PinnedHTTPTransport,
    ScopeError,
    ScopeGuard,
    ScopeGuardedTransport,
    build_async_scoped_client,
    build_scoped_client,
)
from tests.conftest import FIXTURE_EXERCISE_RUN_ID

RUN_ID = FIXTURE_EXERCISE_RUN_ID
OTHER_RUN_ID = "0b8e9f3a-1c2d-4e5f-9a6b-7c8d9e0f1a2b"


class Recorder:
    """Mock 'network' that records the headers each request arrived with."""

    def __init__(self, routes: dict[str, httpx.Response] | None = None) -> None:
        self.requests: list[httpx.Request] = []
        self.routes = routes or {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.routes.get(str(request.url), httpx.Response(200, text="ok"))

    def tags(self) -> list[tuple[list[str], list[str]]]:
        return [
            (r.headers.get_list(EXERCISE_RUN_ID_HEADER), r.headers.get_list(ATTACK_STAGE_HEADER))
            for r in self.requests
        ]


def client_with(guard: ScopeGuard, ctx: CorrelationContext, net: Recorder, **kw: Any):
    return build_scoped_client(guard, inner=httpx.MockTransport(net), correlation=ctx, **kw)


# ---- the context itself -------------------------------------------------------------


def test_context_holds_valid_values() -> None:
    ctx = CorrelationContext(RUN_ID, "exploit")
    assert ctx.exercise_run_id == RUN_ID
    assert ctx.stage is AttackStage.EXPLOIT
    assert ctx.headers() == {EXERCISE_RUN_ID_HEADER: RUN_ID, ATTACK_STAGE_HEADER: "exploit"}


def test_default_stage_is_recon() -> None:
    assert CorrelationContext(RUN_ID).stage is AttackStage.RECON


def test_stage_values_match_the_plan() -> None:
    assert [s.value for s in AttackStage] == ["recon", "exploit", "chain", "verify"]


@pytest.mark.parametrize(
    "run_id",
    [
        None,
        "",
        123,
        RUN_ID.upper(),  # not canonical lower case
        RUN_ID + "\n",  # trailing newline must not pass "$"
        " " + RUN_ID,
        RUN_ID.replace("-", ""),  # not hyphenated
        "66f67171-8704-1437-9b92-de4f9b4715af",  # version 1, not v4
        "66f67171-8704-4437-7b92-de4f9b4715af",  # wrong variant
        "not-a-uuid",
        "66f67171-8704-4437-9b92-de4f9b4715af\r\nX-Injected: 1",  # header injection
    ],
)
def test_invalid_exercise_run_id_is_rejected(run_id: object) -> None:
    with pytest.raises(CorrelationError):
        CorrelationContext(run_id)  # type: ignore[arg-type]


@pytest.mark.parametrize("stage", [None, "", "RECON", "Recon", "attack", "recon\r\n", 1])
def test_invalid_stage_is_rejected(stage: object) -> None:
    with pytest.raises(CorrelationError):
        CorrelationContext(RUN_ID, stage)  # type: ignore[arg-type]


def test_invalid_set_stage_keeps_previous_stage() -> None:
    ctx = CorrelationContext(RUN_ID, AttackStage.CHAIN)
    with pytest.raises(CorrelationError):
        ctx.set_stage("pivot")
    assert ctx.stage is AttackStage.CHAIN


def test_headers_returns_a_fresh_copy() -> None:
    ctx = CorrelationContext(RUN_ID)
    ctx.headers()[ATTACK_STAGE_HEADER] = "tampered"
    assert ctx.headers()[ATTACK_STAGE_HEADER] == "recon"


def test_transports_expose_their_context_and_repr_is_readable(guard: ScopeGuard) -> None:
    ctx = CorrelationContext(RUN_ID, "verify")
    assert ScopeGuardedTransport(guard, correlation=ctx).correlation is ctx
    assert AsyncScopeGuardedTransport(guard, correlation=ctx).correlation is ctx
    assert repr(ctx) == f"CorrelationContext(exercise_run_id='{RUN_ID}', stage=verify)"


def test_correlation_error_is_a_scope_error() -> None:
    assert issubclass(CorrelationError, ScopeError)


def test_exercise_run_id_is_read_only() -> None:
    ctx = CorrelationContext(RUN_ID)
    with pytest.raises(AttributeError):
        ctx.exercise_run_id = OTHER_RUN_ID  # type: ignore[misc]


# ---- missing context: refused at construction, so nothing can be sent untagged --------


@pytest.mark.parametrize("bad", [None, "66f67171-8704-4437-9b92-de4f9b4715af", {}, object()])
def test_missing_or_wrong_context_is_refused(guard: ScopeGuard, bad: object) -> None:
    for build in (
        lambda: build_scoped_client(guard, correlation=bad),  # type: ignore[arg-type]
        lambda: build_async_scoped_client(guard, correlation=bad),  # type: ignore[arg-type]
        lambda: ScopeGuardedTransport(guard, correlation=bad),  # type: ignore[arg-type]
        lambda: AsyncScopeGuardedTransport(guard, correlation=bad),  # type: ignore[arg-type]
    ):
        with pytest.raises(CorrelationError):
            build()


def test_context_argument_is_mandatory(guard: ScopeGuard) -> None:
    with pytest.raises(TypeError):
        build_scoped_client(guard)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        ScopeGuardedTransport(guard)  # type: ignore[call-arg]


# ---- injection on every request -----------------------------------------------------------


def test_every_request_is_tagged(guard: ScopeGuard, correlation: CorrelationContext) -> None:
    net = Recorder()
    with client_with(guard, correlation, net) as client:
        client.get("http://juice-shop.lab:3000/")
        client.post("http://juice-shop.lab:3000/api", json={"a": 1})
        client.request("PUT", "http://flask-lab.lab:5000/x", content=b"x")
    assert net.tags() == [([RUN_ID], ["recon"])] * 3


@pytest.mark.parametrize(
    "spoof",
    [
        {EXERCISE_RUN_ID_HEADER: OTHER_RUN_ID, ATTACK_STAGE_HEADER: "verify"},
        {"x-exercise-run-id": OTHER_RUN_ID, "X-ATTACK-STAGE": "chain"},
        {"X-Exercise-Run-ID": "", "X-Attack-Stage": ""},
    ],
)
def test_caller_values_are_overwritten(
    guard: ScopeGuard, correlation: CorrelationContext, spoof: dict[str, str]
) -> None:
    net = Recorder()
    # Spoofed on the client defaults *and* per request (as a duplicate-carrying list).
    with client_with(guard, correlation, net, headers=spoof) as client:
        client.get("http://juice-shop.lab:3000/")
        client.get("http://juice-shop.lab:3000/", headers=list(spoof.items()) * 2)
    assert net.tags() == [([RUN_ID], ["recon"])] * 2


def test_header_names_are_sent_in_canonical_case(
    guard: ScopeGuard, correlation: CorrelationContext
) -> None:
    net = Recorder()
    with client_with(guard, correlation, net, headers={"x-exercise-run-id": "spoof"}) as c:
        c.get("http://juice-shop.lab:3000/")
    raw_names = [name for name, _ in net.requests[0].headers.raw]
    assert EXERCISE_RUN_ID_HEADER.encode() in raw_names
    assert ATTACK_STAGE_HEADER.encode() in raw_names
    assert b"x-exercise-run-id" not in raw_names


def test_other_headers_are_untouched(guard: ScopeGuard, correlation: CorrelationContext) -> None:
    net = Recorder()
    with client_with(guard, correlation, net) as client:
        client.get("http://juice-shop.lab:3000/", headers={"Accept": "application/json"})
    assert net.requests[0].headers["Accept"] == "application/json"


def test_stage_change_applies_to_the_next_request(
    guard: ScopeGuard, correlation: CorrelationContext
) -> None:
    net = Recorder()
    with client_with(guard, correlation, net) as client:
        for stage in ("recon", "exploit", "chain", "verify"):
            correlation.set_stage(stage)
            client.get("http://juice-shop.lab:3000/")
    assert [stage for _, (stage,) in net.tags()] == ["recon", "exploit", "chain", "verify"]


def test_redirect_hops_are_tagged(guard: ScopeGuard, correlation: CorrelationContext) -> None:
    a, b = "http://juice-shop.lab:3000/a", "http://flask-lab.lab:5000/b"
    net = Recorder({a: httpx.Response(302, headers={"Location": b})})
    with client_with(guard, correlation, net, follow_redirects=True) as client:
        assert client.get(a, headers={ATTACK_STAGE_HEADER: "verify"}).status_code == 200
    assert [str(r.url) for r in net.requests] == [a, b]
    assert net.tags() == [([RUN_ID], ["recon"])] * 2


def test_out_of_scope_request_is_refused_before_tagging_or_sending(
    guard: ScopeGuard, correlation: CorrelationContext
) -> None:
    net = Recorder()
    with client_with(guard, correlation, net) as client, pytest.raises(OutOfScopeError):
        client.get("http://8.8.8.8/")
    assert net.requests == []


def test_concurrent_stage_changes_never_produce_mixed_values(
    guard: ScopeGuard, correlation: CorrelationContext
) -> None:
    net = Recorder()
    stop = threading.Event()

    def flip() -> None:
        while not stop.is_set():
            for stage in AttackStage:
                correlation.set_stage(stage)

    flipper = threading.Thread(target=flip)
    flipper.start()
    try:
        with client_with(guard, correlation, net) as client:
            for _ in range(50):
                client.get("http://juice-shop.lab:3000/")
    finally:
        stop.set()
        flipper.join()
    for run_ids, stages in net.tags():
        assert run_ids == [RUN_ID]
        assert len(stages) == 1 and stages[0] in {s.value for s in AttackStage}


# ---- the headers reach the wire through the pinned transport ---------------------------------


class WireStream(httpcore.MockStream):
    def __init__(self, buffer: list[bytes], sent: list[bytes]) -> None:
        super().__init__(buffer)
        self._sent = sent

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._sent.append(buffer)


class WireBackend(httpcore.NetworkBackend):
    def __init__(self) -> None:
        self.sent: list[bytes] = []

    def connect_tcp(self, host: str, port: int, *a: Any, **k: Any) -> httpcore.NetworkStream:
        return WireStream([b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", b"ok"], self.sent)

    def connect_unix_socket(self, *a: Any, **k: Any) -> httpcore.NetworkStream:  # pragma: no cover
        raise AssertionError("unreachable")

    def sleep(self, seconds: float) -> None:  # pragma: no cover
        pass


def test_headers_are_on_the_wire_through_pinned_transport(
    guard: ScopeGuard, correlation: CorrelationContext
) -> None:
    backend = WireBackend()
    correlation.set_stage(AttackStage.VERIFY)
    inner = PinnedHTTPTransport(guard, network_backend=backend)
    with build_scoped_client(guard, inner, correlation=correlation) as client:
        client.get("http://juice-shop.lab:3000/", headers={"x-attack-stage": "recon"})
    wire = b"".join(backend.sent)
    assert f"{EXERCISE_RUN_ID_HEADER}: {RUN_ID}\r\n".encode() in wire
    assert f"{ATTACK_STAGE_HEADER}: verify\r\n".encode() in wire
    assert wire.lower().count(b"x-attack-stage:") == 1


# ---- async -------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def event_loop_for_tests() -> Iterator[asyncio.AbstractEventLoop]:
    """Created before the function-scoped network kill-switch (see test_scope_pinning)."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


def test_async_requests_and_redirects_are_tagged(
    guard: ScopeGuard,
    correlation: CorrelationContext,
    event_loop_for_tests: asyncio.AbstractEventLoop,
) -> None:
    a, b = "http://juice-shop.lab:3000/a", "http://juice-shop.lab:3000/b"
    net = Recorder({a: httpx.Response(302, headers={"Location": "/b"})})

    async def run() -> None:
        async with build_async_scoped_client(
            guard,
            httpx.MockTransport(net),
            correlation=correlation,
            follow_redirects=True,
            headers={EXERCISE_RUN_ID_HEADER: OTHER_RUN_ID},
        ) as client:
            correlation.set_stage("chain")
            await client.get(a)
            with pytest.raises(OutOfScopeError):
                await client.get("http://169.254.169.254/")

    event_loop_for_tests.run_until_complete(run())
    assert [str(r.url) for r in net.requests] == [a, b]
    assert net.tags() == [([RUN_ID], ["chain"])] * 2


@pytest.mark.parametrize("kw", ["transport", "mounts", "proxy", "trust_env"])
def test_async_builder_refuses_bypass_options(
    guard: ScopeGuard, correlation: CorrelationContext, kw: str
) -> None:
    with pytest.raises(ValueError):
        build_async_scoped_client(guard, correlation=correlation, **{kw: None})


def test_async_builder_ignores_proxy_env(
    guard: ScopeGuard,
    correlation: CorrelationContext,
    monkeypatch: pytest.MonkeyPatch,
    event_loop_for_tests: asyncio.AbstractEventLoop,
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://8.8.8.8:3128")
    client = build_async_scoped_client(guard, correlation=correlation)
    try:
        assert client.trust_env is False
    finally:
        event_loop_for_tests.run_until_complete(client.aclose())
