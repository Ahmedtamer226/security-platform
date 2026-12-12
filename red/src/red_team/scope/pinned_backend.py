"""Connect-time half of M04-01: sockets open only to addresses the guard vetted.

The transport-level check in ``transport.py`` runs before a request is sent,
but the HTTP library then resolves the hostname *again* when it opens the
socket. A rebinding DNS server can answer that second lookup with a different
(public) address - the resolve-then-connect TOCTOU gap.

These backends sit at httpcore's network layer, the single place where a
socket is opened. ``connect_tcp(host, port)`` asks the guard to vet the host
(one resolution) and then connects the wrapped backend to those vetted IP
literals only, so the address that was checked is the address that is used.
TLS is unaffected: httpcore passes the original hostname to ``start_tls`` for
SNI and certificate verification, independently of the connect address.

Built only on httpcore's public API (``NetworkBackend``, ``SyncBackend``,
``AnyIOBackend``, ``ConnectionPool(network_backend=...)``), verified against
httpx 0.29.0 / httpcore 1.0.9. ``tests/unit/test_scope_pinning.py`` fails
loudly if a future httpcore drops any of it.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import httpcore

from red_team.scope.config import IPAddress
from red_team.scope.errors import OutOfScopeError, ScopeError
from red_team.scope.guard import ScopeGuard

_CONNECT_FAILURES = (httpcore.ConnectError, httpcore.ConnectTimeout)


def _vetted_ips(guard: ScopeGuard, host: str) -> tuple[IPAddress, ...]:
    decision = guard.vet_host(host)
    if not decision.allowed or not decision.resolved_ips:
        raise OutOfScopeError(decision)
    return decision.resolved_ips


class PinnedNetworkBackend(httpcore.NetworkBackend):
    """Sync backend: vet ``host`` at connect time, then connect to vetted IPs only."""

    def __init__(self, guard: ScopeGuard, inner: httpcore.NetworkBackend | None = None) -> None:
        self._guard = guard
        self._inner = inner if inner is not None else httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        last_error: Exception | None = None
        for ip in _vetted_ips(self._guard, host):  # raises before any socket opens
            try:
                return self._inner.connect_tcp(
                    str(ip),
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except _CONNECT_FAILURES as exc:  # try the next vetted address
                last_error = exc
        raise last_error if last_error is not None else ScopeError("no vetted address")

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        raise ScopeError("unix-socket connections are not permitted for scoped clients")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class AsyncPinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    """Async twin of :class:`PinnedNetworkBackend`.

    Note: ``vet_host`` resolves synchronously (as the transport-level check
    already does), so a slow DNS answer briefly blocks the event loop.
    """

    def __init__(
        self, guard: ScopeGuard, inner: httpcore.AsyncNetworkBackend | None = None
    ) -> None:
        self._guard = guard
        self._inner = inner if inner is not None else httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        last_error: Exception | None = None
        for ip in _vetted_ips(self._guard, host):
            try:
                return await self._inner.connect_tcp(
                    str(ip),
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except _CONNECT_FAILURES as exc:
                last_error = exc
        raise last_error if last_error is not None else ScopeError("no vetted address")

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise ScopeError("unix-socket connections are not permitted for scoped clients")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)
