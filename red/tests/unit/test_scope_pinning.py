"""M04-01 connect-time pinning: the socket goes only to the IP the guard vetted.

Closes the resolve-then-connect (DNS TOCTOU / rebinding) gap. No real sockets
or DNS: answers come from scripted resolvers and connections from httpcore's
MockStream, and the autouse kill-switch in conftest.py stays active.
"""

from __future__ import annotations

import asyncio
import inspect
import socket
from collections.abc import Iterator
from typing import Any

import httpcore
import httpx
import pytest

from red_team.scope import (
    AsyncPinnedHTTPTransport,
    AsyncPinnedNetworkBackend,
    AsyncScopeGuardedTransport,
    CorrelationContext,
    OutOfScopeError,
    PinnedHTTPTransport,
    PinnedNetworkBackend,
    ScopeError,
    ScopeGuard,
    ScopeGuardedTransport,
    ScopeReason,
    StaticResolver,
    build_scoped_client,
    load_scope_config,
)
from tests.conftest import FIXTURE_EXERCISE_RUN_ID, SCOPE_CONFIG_PATH

LAB_IP = "172.20.0.10"
LAB_IP_2 = "172.20.0.14"
PUBLIC_IP = "203.0.113.66"  # RFC 5737 documentation range, never routed


def ctx() -> CorrelationContext:
    return CorrelationContext(FIXTURE_EXERCISE_RUN_ID)


def http_response(status: int = 200, body: bytes = b"ok", extra: str = "") -> list[bytes]:
    head = f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\n{extra}\r\n"
    return [head.encode(), body]


class ScriptedResolver:
    """Returns successive scripted answers per hostname (simulates rebinding)."""

    def __init__(self, script: dict[str, list[list[str]]]) -> None:
        self._script = {k: list(v) for k, v in script.items()}
        self._static = StaticResolver({})

    def resolve(self, hostname: str) -> list[Any]:
        answers = self._script[hostname.lower().rstrip(".")]
        current = answers.pop(0) if len(answers) > 1 else answers[0]
        self._static.set(hostname, current)
        return self._static.resolve(hostname)


def scripted_guard(script: dict[str, list[list[str]]]) -> ScopeGuard:
    return ScopeGuard(load_scope_config(SCOPE_CONFIG_PATH), ScriptedResolver(script))


class RecordingStream(httpcore.MockStream):
    def __init__(self, buffer: list[bytes], tls_names: list[str | None]) -> None:
        super().__init__(buffer)
        self._tls_names = tls_names

    def start_tls(self, ssl_context: Any, server_hostname: str | None = None, timeout: Any = None):
        self._tls_names.append(server_hostname)
        return self


class RecordingBackend(httpcore.NetworkBackend):
    """Stands in for the real socket layer and records every connect target."""

    def __init__(self, responses: list[list[bytes]], fail_on: set[str] | None = None) -> None:
        self.connected: list[tuple[str, int]] = []
        self.tls_names: list[str | None] = []
        self._responses = responses
        self._fail_on = fail_on or set()

    def connect_tcp(self, host: str, port: int, *a: Any, **k: Any) -> httpcore.NetworkStream:
        self.connected.append((host, port))
        if host in self._fail_on:
            raise httpcore.ConnectError(f"refused by {host}")
        return RecordingStream(list(self._responses.pop(0)), self.tls_names)

    def connect_unix_socket(self, *a: Any, **k: Any) -> httpcore.NetworkStream:  # pragma: no cover
        raise AssertionError("unix socket must never be reached")

    def sleep(self, seconds: float) -> None:  # pragma: no cover
        pass


class AsyncRecordingStream(httpcore.AsyncMockStream):
    pass


class AsyncRecordingBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, responses: list[list[bytes]], fail_on: set[str] | None = None) -> None:
        self.connected: list[tuple[str, int]] = []
        self._responses = responses
        self._fail_on = fail_on or set()

    async def connect_tcp(self, host: str, port: int, *a: Any, **k: Any):
        self.connected.append((host, port))
        if host in self._fail_on:
            raise httpcore.ConnectError(f"refused by {host}")
        return AsyncRecordingStream(list(self._responses.pop(0)))

    async def connect_unix_socket(self, *a: Any, **k: Any):  # pragma: no cover
        raise AssertionError("unix socket must never be reached")

    async def sleep(self, seconds: float) -> None:  # pragma: no cover
        pass


def pinned_client(guard: ScopeGuard, backend: RecordingBackend, **kw: Any) -> httpx.Client:
    return build_scoped_client(
        guard, PinnedHTTPTransport(guard, network_backend=backend), correlation=ctx(), **kw
    )


# ---- the TOCTOU gap itself ------------------------------------------------------


def test_rebinding_between_check_and_connect_is_blocked() -> None:
    # 1st lookup (URL check): lab IP. 2nd lookup (connect time): public IP.
    guard = scripted_guard({"juice-shop.lab": [[LAB_IP], [PUBLIC_IP]]})
    backend = RecordingBackend([http_response()])
    with pinned_client(guard, backend) as client, pytest.raises(OutOfScopeError) as exc:
        client.get("http://juice-shop.lab:3000/rest/products")
    assert exc.value.decision.reason is ScopeReason.IP_NOT_IN_ALLOWED_NETWORK
    assert backend.connected == []  # no connection attempt at all


def test_connects_to_vetted_ip_not_hostname(guard: ScopeGuard) -> None:
    backend = RecordingBackend([http_response(body=b"products")])
    with pinned_client(guard, backend) as client:
        assert client.get("http://juice-shop.lab:3000/rest/products").text == "products"
    assert backend.connected == [(LAB_IP, 3000)]


def test_default_client_is_pinned_and_real_socket_targets_vetted_ip(
    guard: ScopeGuard, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Default build_scoped_client: the real SyncBackend is asked for the IP literal."""
    attempts: list[tuple[Any, ...]] = []

    def fake_create_connection(address: tuple[str, int], *a: Any, **k: Any) -> socket.socket:
        attempts.append(address)
        raise OSError("blocked in tests")

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    with build_scoped_client(guard, correlation=ctx()) as client:
        assert isinstance(client._transport, ScopeGuardedTransport)  # noqa: SLF001
        assert isinstance(client._transport.inner, PinnedHTTPTransport)  # noqa: SLF001
        with pytest.raises(httpx.ConnectError):
            client.get("http://juice-shop.lab:3000/")
    assert attempts == [(LAB_IP, 3000)]


def test_default_client_blocks_rebinding_before_any_socket() -> None:
    guard = scripted_guard({"juice-shop.lab": [[LAB_IP], [PUBLIC_IP]]})
    with build_scoped_client(guard, correlation=ctx()) as client, pytest.raises(OutOfScopeError):
        client.get("http://juice-shop.lab:3000/")
    # Reaching the kill-switch would have raised NetworkAccessError instead.


def test_mixed_answer_at_connect_time_is_rejected_whole() -> None:
    guard = scripted_guard({"juice-shop.lab": [[LAB_IP], [LAB_IP, PUBLIC_IP]]})
    backend = RecordingBackend([http_response()])
    with pinned_client(guard, backend) as client, pytest.raises(OutOfScopeError):
        client.get("http://juice-shop.lab:3000/")
    assert backend.connected == []


def test_next_vetted_ip_is_tried_after_connect_failure() -> None:
    guard = scripted_guard({"juice-shop.lab": [[LAB_IP, LAB_IP_2]]})
    backend = RecordingBackend([http_response()], fail_on={LAB_IP})
    with pinned_client(guard, backend) as client:
        assert client.get("http://juice-shop.lab:3000/").status_code == 200
    assert backend.connected == [(LAB_IP, 3000), (LAB_IP_2, 3000)]


def test_all_vetted_ips_failing_raises_httpx_connect_error() -> None:
    guard = scripted_guard({"juice-shop.lab": [[LAB_IP]]})
    backend = RecordingBackend([], fail_on={LAB_IP})
    with pinned_client(guard, backend) as client, pytest.raises(httpx.ConnectError):
        client.get("http://juice-shop.lab:3000/")


def test_ip_literal_url_connects_to_that_ip(guard: ScopeGuard) -> None:
    backend = RecordingBackend([http_response()])
    with pinned_client(guard, backend) as client:
        client.get("http://127.0.0.1:8080/")
    assert backend.connected == [("127.0.0.1", 8080)]


def test_tls_keeps_hostname_for_sni_while_connecting_to_ip(guard: ScopeGuard) -> None:
    backend = RecordingBackend([http_response()])
    with pinned_client(guard, backend) as client:
        assert client.get("https://juice-shop.lab:3443/").status_code == 200
    assert backend.connected == [(LAB_IP, 3443)]
    assert backend.tls_names == ["juice-shop.lab"]


def test_redirect_hop_is_pinned_and_rebinding_on_it_is_blocked() -> None:
    guard = scripted_guard(
        {
            "juice-shop.lab": [[LAB_IP]],
            "flask-lab.lab": [["172.20.0.11"], [PUBLIC_IP]],  # 2nd host rebinds
        }
    )
    redirect = http_response(302, b"", "Location: http://flask-lab.lab:5000/\r\n")
    backend = RecordingBackend([redirect, http_response()])
    with (
        pinned_client(guard, backend, follow_redirects=True) as client,
        pytest.raises(OutOfScopeError),
    ):
        client.get("http://juice-shop.lab:3000/go")
    assert backend.connected == [(LAB_IP, 3000)]


def test_in_scope_redirect_to_second_host_is_pinned() -> None:
    guard = scripted_guard({"juice-shop.lab": [[LAB_IP]], "flask-lab.lab": [["172.20.0.11"]]})
    redirect = http_response(302, b"", "Location: http://flask-lab.lab:5000/\r\n")
    backend = RecordingBackend([redirect, http_response()])
    with pinned_client(guard, backend, follow_redirects=True) as client:
        assert client.get("http://juice-shop.lab:3000/go").status_code == 200
    assert backend.connected == [(LAB_IP, 3000), ("172.20.0.11", 5000)]


# ---- backend in isolation ---------------------------------------------------------


@pytest.mark.parametrize("host", ["public.example", "metadata.lab", "unlisted.lab", ""])
def test_backend_refuses_unvetted_hosts(guard: ScopeGuard, host: str) -> None:
    backend = RecordingBackend([http_response()])
    with pytest.raises(OutOfScopeError):
        PinnedNetworkBackend(guard, backend).connect_tcp(host, 80)
    assert backend.connected == []


def test_backend_refuses_unix_sockets(guard: ScopeGuard) -> None:
    with pytest.raises(ScopeError):
        PinnedNetworkBackend(guard).connect_unix_socket("/var/run/docker.sock")


# ---- no bypass: only pinned or mock transports may be wrapped -------------------------


def test_unpinned_inner_transport_is_rejected(guard: ScopeGuard) -> None:
    with pytest.raises(ValueError, match="inner transport"):
        build_scoped_client(guard, inner=httpx.HTTPTransport(), correlation=ctx())
    with pytest.raises(ValueError, match="inner transport"):
        ScopeGuardedTransport(guard, httpx.HTTPTransport(), correlation=ctx())
    with pytest.raises(ValueError, match="inner transport"):
        AsyncScopeGuardedTransport(guard, httpx.AsyncHTTPTransport(), correlation=ctx())


def test_async_default_inner_is_pinned(guard: ScopeGuard) -> None:
    assert isinstance(
        AsyncScopeGuardedTransport(guard, correlation=ctx()).inner, AsyncPinnedHTTPTransport
    )


# ---- async path ---------------------------------------------------------------------


@pytest.fixture(scope="module")
def event_loop_for_tests() -> Iterator[asyncio.AbstractEventLoop]:
    """Created before the function-scoped kill-switch is applied.

    On Windows a new event loop opens a local socketpair (a real connect()),
    which the kill-switch would block; creating it at module scope avoids that.
    The loop itself does no network I/O in these tests.
    """
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


def test_async_rebinding_is_blocked(event_loop_for_tests: asyncio.AbstractEventLoop) -> None:
    guard = scripted_guard({"juice-shop.lab": [[LAB_IP], [PUBLIC_IP]]})
    backend = AsyncRecordingBackend([http_response()])

    async def run() -> None:
        transport = AsyncScopeGuardedTransport(
            guard, AsyncPinnedHTTPTransport(guard, network_backend=backend), correlation=ctx()
        )
        async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
            with pytest.raises(OutOfScopeError):
                await client.get("http://juice-shop.lab:3000/")

    event_loop_for_tests.run_until_complete(run())
    assert backend.connected == []


def test_async_connects_to_vetted_ip(
    guard: ScopeGuard, event_loop_for_tests: asyncio.AbstractEventLoop
) -> None:
    backend = AsyncRecordingBackend([http_response(body=b"hi")])

    async def run() -> str:
        transport = AsyncScopeGuardedTransport(
            guard, AsyncPinnedHTTPTransport(guard, network_backend=backend), correlation=ctx()
        )
        async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
            return (await client.get("http://juice-shop.lab:3000/")).text

    assert event_loop_for_tests.run_until_complete(run()) == "hi"
    assert backend.connected == [(LAB_IP, 3000)]


def test_async_backend_refuses_unvetted_host_and_unix_socket(
    guard: ScopeGuard, event_loop_for_tests: asyncio.AbstractEventLoop
) -> None:
    backend = AsyncPinnedNetworkBackend(guard, AsyncRecordingBackend([]))
    with pytest.raises(OutOfScopeError):
        event_loop_for_tests.run_until_complete(backend.connect_tcp("public.example", 80))
    with pytest.raises(ScopeError):
        event_loop_for_tests.run_until_complete(backend.connect_unix_socket("lab.sock"))


def test_async_next_vetted_ip_is_tried_after_connect_failure(
    event_loop_for_tests: asyncio.AbstractEventLoop,
) -> None:
    guard = scripted_guard({"juice-shop.lab": [[LAB_IP, LAB_IP_2]]})
    inner = AsyncRecordingBackend([http_response()], fail_on={LAB_IP})
    stream = event_loop_for_tests.run_until_complete(
        AsyncPinnedNetworkBackend(guard, inner).connect_tcp("juice-shop.lab", 3000)
    )
    assert stream is not None
    assert inner.connected == [(LAB_IP, 3000), (LAB_IP_2, 3000)]

    failing = AsyncPinnedNetworkBackend(
        scripted_guard({"juice-shop.lab": [[LAB_IP]]}),
        AsyncRecordingBackend([], fail_on={LAB_IP}),
    )
    with pytest.raises(httpcore.ConnectError):
        event_loop_for_tests.run_until_complete(failing.connect_tcp("juice-shop.lab", 3000))


def test_sleep_is_delegated(guard: ScopeGuard, event_loop_for_tests: asyncio.AbstractEventLoop):
    calls: list[float] = []

    class SleepRecorder(RecordingBackend):
        def sleep(self, seconds: float) -> None:
            calls.append(seconds)

    class AsyncSleepRecorder(AsyncRecordingBackend):
        async def sleep(self, seconds: float) -> None:
            calls.append(seconds)

    PinnedNetworkBackend(guard, SleepRecorder([])).sleep(0.5)
    event_loop_for_tests.run_until_complete(
        AsyncPinnedNetworkBackend(guard, AsyncSleepRecorder([])).sleep(0.25)
    )
    assert calls == [0.5, 0.25]


# ---- compatibility tripwire -----------------------------------------------------------


def test_httpcore_public_api_used_by_pinning_still_exists() -> None:
    """Fails loudly if an httpx/httpcore upgrade removes what the pinning relies on."""
    for name in ("NetworkBackend", "AsyncNetworkBackend", "SyncBackend", "AnyIOBackend"):
        assert name in httpcore.__all__
    for pool in (httpcore.ConnectionPool, httpcore.AsyncConnectionPool):
        assert "network_backend" in inspect.signature(pool).parameters
    params = inspect.signature(httpcore.NetworkBackend.connect_tcp).parameters
    assert list(params)[:3] == ["self", "host", "port"]
    assert callable(httpx.create_ssl_context)
