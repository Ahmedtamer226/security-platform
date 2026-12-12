"""Transport-level enforcement: the guard runs before the (mock) socket layer,
including on every redirect hop. Uses httpx.MockTransport - no network."""

from __future__ import annotations

import httpx
import pytest

from red_team.scope import (
    AsyncScopeGuardedTransport,
    CorrelationContext,
    OutOfScopeError,
    ScopeGuard,
    ScopeGuardedTransport,
    build_scoped_client,
)


def _run_without_event_loop(coro):
    """Drive a coroutine that never truly suspends (MockTransport does no I/O).

    asyncio.run() is avoided on purpose: on Windows its self-pipe uses
    socket.socketpair(), which calls connect() and would trip the autouse
    network kill-switch in conftest.py.
    """
    try:
        coro.send(None)
    except StopIteration as done:
        return done.value
    coro.close()
    raise RuntimeError("coroutine suspended - it attempted real async I/O")


class Recorder:
    """Mock 'network': records which URLs actually reached the socket layer."""

    def __init__(self, routes: dict[str, httpx.Response] | None = None) -> None:
        self.seen: list[str] = []
        self.routes = routes or {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(str(request.url))
        return self.routes.get(str(request.url), httpx.Response(200, text="ok"))


def test_in_scope_request_passes(guard: ScopeGuard, correlation: CorrelationContext) -> None:
    net = Recorder()
    with build_scoped_client(
        guard, inner=httpx.MockTransport(net), correlation=correlation
    ) as client:
        assert client.get("http://juice-shop.lab:3000/rest/products").status_code == 200
    assert net.seen == ["http://juice-shop.lab:3000/rest/products"]


def test_out_of_scope_request_never_reaches_socket(
    guard: ScopeGuard, correlation: CorrelationContext
) -> None:
    net = Recorder()
    with build_scoped_client(
        guard, inner=httpx.MockTransport(net), correlation=correlation
    ) as client:
        with pytest.raises(OutOfScopeError):
            client.get("http://8.8.8.8/")
    assert net.seen == []


def test_redirect_off_scope_is_blocked_before_following(
    guard: ScopeGuard, correlation: CorrelationContext
) -> None:
    start = "http://juice-shop.lab:3000/redirect?to=x"
    net = Recorder({start: httpx.Response(302, headers={"Location": "http://169.254.169.254/"})})
    with build_scoped_client(
        guard, inner=httpx.MockTransport(net), correlation=correlation, follow_redirects=True
    ) as c:
        with pytest.raises(OutOfScopeError) as exc:
            c.get(start)
    assert net.seen == [start]  # first hop sent, metadata hop never sent
    assert "169.254.169.254" in exc.value.decision.url


def test_in_scope_redirect_chain_is_followed(
    guard: ScopeGuard, correlation: CorrelationContext
) -> None:
    a = "http://juice-shop.lab:3000/a"
    b = "http://juice-shop.lab:3000/b"
    net = Recorder({a: httpx.Response(301, headers={"Location": "/b"})})
    with build_scoped_client(
        guard, inner=httpx.MockTransport(net), correlation=correlation, follow_redirects=True
    ) as c:
        assert c.get(a).status_code == 200
    assert net.seen == [a, b]


@pytest.mark.parametrize("kw", ["transport", "mounts", "proxy", "trust_env"])
def test_scoped_client_refuses_bypass_options(
    guard: ScopeGuard, correlation: CorrelationContext, kw: str
) -> None:
    with pytest.raises(ValueError):
        build_scoped_client(guard, correlation=correlation, **{kw: None})


def test_scoped_client_ignores_proxy_env(
    guard: ScopeGuard, correlation: CorrelationContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://8.8.8.8:3128")
    with build_scoped_client(
        guard, inner=httpx.MockTransport(Recorder()), correlation=correlation
    ) as client:
        assert client.trust_env is False


def test_sync_transport_direct(guard: ScopeGuard, correlation: CorrelationContext) -> None:
    t = ScopeGuardedTransport(guard, httpx.MockTransport(Recorder()), correlation=correlation)
    with pytest.raises(OutOfScopeError):
        t.handle_request(httpx.Request("GET", "http://public.example/"))


def test_async_transport_blocks(guard: ScopeGuard, correlation: CorrelationContext) -> None:
    net = Recorder()

    async def run() -> None:
        transport = AsyncScopeGuardedTransport(
            guard, httpx.MockTransport(net), correlation=correlation
        )
        async with httpx.AsyncClient(transport=transport, trust_env=False) as c:
            assert (await c.get("http://localhost/")).status_code == 200
            with pytest.raises(OutOfScopeError):
                await c.get("http://8.8.8.8/")

    _run_without_event_loop(run())
    assert net.seen == ["http://localhost/"]
